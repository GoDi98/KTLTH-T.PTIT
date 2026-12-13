package com.example.passwordmanager.service;

import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;

/**
 * Dịch vụ cài đặt thuật toán xác thực mật khẩu dùng một lần theo thời gian
 * <b>TOTP (RFC 6238 / HOTP RFC 4226)</b> kết hợp mã hóa Base32 (RFC 4648).
 * <p>
 * Tương thích ngoại tuyến hoàn toàn với Google Authenticator, Microsoft Authenticator
 * và các ứng dụng xác thực chuẩn TOTP (HMAC-SHA1, 6 chữ số, chu kỳ 30 giây, sai số ±1 bước).
 * Sử dụng phép so sánh hằng thời gian {@link MessageDigest#isEqual(byte[], byte[])} để phòng chống Timing Attack.
 * </p>
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
@Service
public class TotpService {

    /** Bảng chữ cái chuẩn Base32 theo đặc tả RFC 4648. */
    private static final String BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    /** Tên đơn vị phát hành hiển thị trong ứng dụng Authenticator. */
    private static final String ISSUER = "SecureVault";

    /** Độ dài khóa bí mật ngẫu nhiên: 20 byte = 160 bit (tương ứng 32 ký tự Base32). */
    private static final int SECRET_BYTES = 20;

    /** Chu kỳ đổi mã OTP chuẩn RFC 6238: 30 giây. */
    private static final long TIME_STEP_SECONDS = 30L;

    private final SecureRandom random = new SecureRandom();

    /**
     * Sinh một khóa bí mật TOTP ngẫu nhiên 160-bit và mã hóa sang chuỗi Base32 (32 ký tự).
     *
     * @return chuỗi khóa bí mật Base32
     */
    public String newSecret() {
        byte[] bytes = new byte[SECRET_BYTES];
        random.nextBytes(bytes);
        return encodeBase32(bytes);
    }

    /**
     * Tạo chuỗi Key URI chuẩn {@code otpauth://totp/...} dùng để tạo mã QR cho ứng dụng Authenticator.
     * Tên người dùng được mã hóa URL để tránh lỗi ký tự đặc biệt.
     *
     * @param username tên đăng nhập của tài khoản
     * @param secret   khóa bí mật TOTP dạng Base32
     * @return chuỗi URI chuẩn tương thích Google/Microsoft Authenticator
     */
    public String provisioningUri(String username, String secret) {
        String encodedUser = URLEncoder.encode(username, StandardCharsets.UTF_8);
        return "otpauth://totp/" + ISSUER + ":" + encodedUser
                + "?secret=" + secret
                + "&issuer=" + ISSUER
                + "&algorithm=SHA1&digits=6&period=" + TIME_STEP_SECONDS;
    }

    /**
     * Xác minh mã OTP 6 chữ số tại thời điểm hiện tại, cho phép sai lệch đồng hồ ±30 giây
     * (kiểm tra 3 cửa sổ thời gian: {@code step - 1}, {@code step}, {@code step + 1}).
     *
     * @param secret khóa bí mật TOTP dạng Base32
     * @param code   mã 6 chữ số do người dùng nhập
     * @return {@code true} nếu mã hợp lệ trong cửa sổ thời gian cho phép
     */
    public boolean verify(String secret, String code) {
        long currentStep = Instant.now().getEpochSecond() / TIME_STEP_SECONDS;
        return verifyAtStep(secret, code, currentStep);
    }

    /**
     * Xác minh mã OTP 6 chữ số tại một bước thời gian chỉ định (hỗ trợ kiểm thử đơn vị xác định).
     *
     * @param secret khóa bí mật TOTP dạng Base32
     * @param code   mã 6 chữ số cần kiểm tra
     * @param step   chỉ số bước thời gian ({@code epochSecond / 30})
     * @return {@code true} nếu khớp với một trong ba cửa sổ {@code [step - 1, step + 1]}
     */
    boolean verifyAtStep(String secret, String code, long step) {
        if (secret == null || code == null || !code.matches("\\d{6}")) {
            return false;
        }
        byte[] providedBytes = code.getBytes(StandardCharsets.US_ASCII);
        for (long offset = -1; offset <= 1; offset++) {
            String expected = generate(secret, step + offset);
            // So sánh hằng thời gian để tránh rò rỉ thông tin qua thời gian phản hồi
            if (MessageDigest.isEqual(expected.getBytes(StandardCharsets.US_ASCII), providedBytes)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Tính mã OTP 6 chữ số cho một bước thời gian theo thuật toán HMAC-SHA1 và Dynamic Truncation (RFC 4226).
     *
     * @param secret khóa bí mật Base32
     * @param step   giá trị bộ đếm thời gian 64-bit Big-Endian
     * @return chuỗi mã OTP gồm đúng 6 chữ số (có đệm số 0 ở đầu nếu cần)
     * @throws IllegalStateException nếu quá trình tính toán HMAC-SHA1 gặp lỗi
     */
    String generate(String secret, long step) {
        try {
            byte[] key = decodeBase32(secret);
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(key, "HmacSHA1"));

            byte[] counterBytes = ByteBuffer.allocate(8).putLong(step).array();
            byte[] hash = mac.doFinal(counterBytes);

            // Dynamic Truncation theo RFC 4226: lấy 4 bit thấp nhất của byte cuối làm vị trí offset
            int offset = hash[hash.length - 1] & 0x0F;
            int binaryCode = ((hash[offset] & 0x7F) << 24)
                    | ((hash[offset + 1] & 0xFF) << 16)
                    | ((hash[offset + 2] & 0xFF) << 8)
                    | (hash[offset + 3] & 0xFF);

            return String.format("%06d", binaryCode % 1_000_000);
        } catch (Exception e) {
            throw new IllegalStateException("Không thể tạo mã OTP", e);
        }
    }

    /**
     * Mã hóa mảng byte sang chuỗi Base32 không đệm theo chuẩn RFC 4648.
     *
     * @param data mảng byte đầu vào
     * @return chuỗi Base32 gồm các ký tự {@code A-Z, 2-7}
     */
    private String encodeBase32(byte[] data) {
        StringBuilder out = new StringBuilder();
        int buffer = 0;
        int bitsLeft = 0;
        for (byte b : data) {
            buffer = (buffer << 8) | (b & 0xFF);
            bitsLeft += 8;
            while (bitsLeft >= 5) {
                out.append(BASE32_ALPHABET.charAt((buffer >> (bitsLeft - 5)) & 0x1F));
                bitsLeft -= 5;
            }
        }
        if (bitsLeft > 0) {
            out.append(BASE32_ALPHABET.charAt((buffer << (5 - bitsLeft)) & 0x1F));
        }
        return out.toString();
    }

    /**
     * Giải mã chuỗi Base32 sang mảng byte gốc.
     *
     * @param encoded chuỗi Base32 cần giải mã
     * @return mảng byte khóa bí mật
     * @throws IllegalArgumentException nếu chuỗi chứa ký tự không thuộc bảng chữ cái Base32
     */
    private byte[] decodeBase32(String encoded) {
        String normalized = encoded.replace("=", "").replace(" ", "").toUpperCase();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int buffer = 0;
        int bitsLeft = 0;
        for (char c : normalized.toCharArray()) {
            int val = BASE32_ALPHABET.indexOf(c);
            if (val < 0) {
                throw new IllegalArgumentException("Secret TOTP không hợp lệ");
            }
            buffer = (buffer << 5) | val;
            bitsLeft += 5;
            if (bitsLeft >= 8) {
                out.write((buffer >> (bitsLeft - 8)) & 0xFF);
                bitsLeft -= 8;
            }
        }
        return out.toByteArray();
    }
}
