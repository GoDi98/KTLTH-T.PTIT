package com.example.passwordmanager.service;

import com.example.passwordmanager.entity.AppUser;
import com.example.passwordmanager.repository.AppUserRepository;
import com.google.zxing.BarcodeFormat;
import com.google.zxing.client.j2se.MatrixToImageWriter;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.ByteArrayOutputStream;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Optional;

/**
 * Dịch vụ nghiệp vụ quản lý vòng đời Xác thực đa yếu tố (MFA – TOTP).
 * <p>
 * Được tách riêng khỏi {@code MfaController} theo nguyên tắc Trách nhiệm Đơn lẻ (SRP)
 * của Lập trình hướng đối tượng nhằm cô lập toàn bộ nghiệp vụ sinh mã QR (qua thư viện ngoài
 * Google ZXing chạy cục bộ), mã hóa khóa bí mật TOTP, tạo/băm 8 mã dự phòng dùng một lần
 * và xác minh đăng nhập MFA.
 * </p>
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
@Service
public class MfaService {

    /** Kích thước ảnh mã QR PNG đầu ra (260 x 260 pixel). */
    private static final int QR_SIZE_PX = 260;

    /** Số lượng mã khôi phục dùng một lần được cấp khi bật MFA. */
    private static final int RECOVERY_CODE_COUNT = 8;

    /** Số byte ngẫu nhiên sinh cho mỗi mã khôi phục (5 byte -> 7 ký tự Base64URL). */
    private static final int RECOVERY_CODE_BYTES = 5;

    private final AppUserRepository users;
    private final TotpService totp;
    private final CryptoService crypto;
    private final PasswordEncoder encoder;
    private final SecureRandom random = new SecureRandom();

    /**
     * Khởi tạo dịch vụ MFA với các thành phần mật mã và lưu trữ cần thiết.
     *
     * @param users   kho truy vấn tài khoản người dùng
     * @param totp    dịch vụ tính toán và kiểm tra TOTP RFC 6238
     * @param crypto  dịch vụ mã hóa AES-256-GCM cho khóa bí mật TOTP
     * @param encoder bộ băm BCrypt cho danh sách mã dự phòng dùng một lần
     */
    public MfaService(AppUserRepository users, TotpService totp, CryptoService crypto, PasswordEncoder encoder) {
        this.users = users;
        this.totp = totp;
        this.crypto = crypto;
        this.encoder = encoder;
    }

    /**
     * Sinh ảnh mã QR định dạng PNG từ khóa thiết lập TOTP.
     * <p>
     * <b>Thư viện ngoài sử dụng:</b> Gọi trực tiếp {@link QRCodeWriter} và {@link MatrixToImageWriter}
     * thuộc thư viện <b>Google ZXing 3.5.3</b> cục bộ trên server (không gọi API tạo QR qua Internet)
     * để bảo mật tuyệt đối khóa bí mật TOTP.
     * </p>
     *
     * @param username tên đăng nhập hiển thị trong ứng dụng Authenticator
     * @param secret   khóa bí mật TOTP dạng Base32
     * @return mảng byte của ảnh PNG kích thước 260x260 px
     * @throws Exception nếu quá trình mã hóa ma trận QR hoặc ghi PNG xảy ra lỗi
     */
    public byte[] generateQrPng(String username, String secret) throws Exception {
        String uri = totp.provisioningUri(username, secret);

        // Gọi thư viện ngoài Google ZXing cục bộ để kết xuất ma trận QR sang PNG
        BitMatrix matrix = new QRCodeWriter().encode(uri, BarcodeFormat.QR_CODE, QR_SIZE_PX, QR_SIZE_PX);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        MatrixToImageWriter.writeToStream(matrix, "PNG", out);
        return out.toByteArray();
    }

    /**
     * Xác minh mã OTP lần đầu để kích hoạt MFA cho tài khoản.
     * Khi hợp lệ: mã hóa khóa TOTP bằng AES-256-GCM, sinh 8 mã dự phòng dùng 1 lần,
     * băm BCrypt danh sách mã dự phòng lưu CSDL và trả về danh sách mã gốc duy nhất một lần.
     *
     * @param user        tài khoản cần bật MFA
     * @param setupSecret khóa TOTP tạm lưu trong phiên thiết lập
     * @param otpCode     mã 6 chữ số người dùng xác nhận từ ứng dụng Authenticator
     * @return {@link Optional} chứa danh sách 8 mã dự phòng (văn bản rõ) nếu kích hoạt thành công;
     *         {@link Optional#empty()} nếu mã OTP sai hoặc khóa tạm không hợp lệ
     */
    @Transactional
    public Optional<List<String>> enableMfa(AppUser user, String setupSecret, String otpCode) {
        if (setupSecret == null || !totp.verify(setupSecret, otpCode)) {
            return Optional.empty();
        }

        List<String> recoveryCodes = new ArrayList<>(RECOVERY_CODE_COUNT);
        List<String> recoveryHashes = new ArrayList<>(RECOVERY_CODE_COUNT);

        for (int i = 0; i < RECOVERY_CODE_COUNT; i++) {
            byte[] randomBytes = new byte[RECOVERY_CODE_BYTES];
            random.nextBytes(randomBytes);
            String plainCode = Base64.getUrlEncoder()
                    .withoutPadding()
                    .encodeToString(randomBytes)
                    .toUpperCase();
            recoveryCodes.add(plainCode);
            recoveryHashes.add(encoder.encode(plainCode));
        }

        // Mã hóa TOTP secret bằng AES-256-GCM và lưu các mã dự phòng ở dạng băm BCrypt
        user.setMfaSecret(crypto.encrypt(setupSecret));
        user.setMfaRecoveryHashes(String.join("|", recoveryHashes));
        user.setMfaEnabled(true);
        users.save(user);

        return Optional.of(recoveryCodes);
    }

    /**
     * Tắt MFA sau khi xác minh thành công mã OTP 6 chữ số hiện tại.
     * Xóa sạch khóa bí mật và các mã dự phòng khỏi cơ sở dữ liệu.
     *
     * @param user    tài khoản cần tắt MFA
     * @param otpCode mã OTP xác nhận
     * @return {@code true} nếu tắt MFA thành công, {@code false} nếu mã OTP không đúng
     */
    @Transactional
    public boolean disableMfa(AppUser user, String otpCode) {
        if (!user.isMfaEnabled() || user.getMfaSecret() == null) {
            return false;
        }
        String decryptedSecret = crypto.decrypt(user.getMfaSecret());
        if (!totp.verify(decryptedSecret, otpCode)) {
            return false;
        }

        user.setMfaEnabled(false);
        user.setMfaSecret(null);
        user.setMfaRecoveryHashes(null);
        users.save(user);
        return true;
    }

    /**
     * Xác minh mã người dùng nhập tại màn hình {@code /mfa/verify}.
     * Ưu tiên kiểm tra theo TOTP 6 chữ số; nếu không khớp sẽ đối chiếu với danh sách mã dự phòng
     * băm BCrypt và lập tức hủy (tiêu thụ) mã dự phòng đã dùng để đảm bảo tính dùng một lần.
     *
     * @param user tài khoản đang xác minh
     * @param code mã OTP 6 chữ số hoặc một mã dự phòng
     * @return {@code true} nếu xác minh thành công
     */
    @Transactional
    public boolean verifyMfaOrRecovery(AppUser user, String code) {
        if (!user.isMfaEnabled() || user.getMfaSecret() == null || code == null || code.isBlank()) {
            return false;
        }
        String trimmedCode = code.trim();

        // 1. Thử xác minh bằng mã OTP 6 chữ số từ ứng dụng Authenticator
        String decryptedSecret = crypto.decrypt(user.getMfaSecret());
        if (totp.verify(decryptedSecret, trimmedCode)) {
            return true;
        }

        // 2. Nếu không khớp OTP, kiểm tra với các mã khôi phục dùng một lần (BCrypt)
        String storedHashes = Optional.ofNullable(user.getMfaRecoveryHashes()).orElse("");
        List<String> hashes = new ArrayList<>(Arrays.asList(storedHashes.split("\\|")));
        for (int i = 0; i < hashes.size(); i++) {
            String hash = hashes.get(i);
            if (!hash.isBlank() && encoder.matches(trimmedCode, hash)) {
                // Xóa ngay mã dự phòng vừa dùng để không thể tái sử dụng lần thứ hai
                hashes.remove(i);
                user.setMfaRecoveryHashes(String.join("|", hashes));
                users.save(user);
                return true;
            }
        }
        return false;
    }
}
