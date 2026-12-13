package com.example.passwordmanager.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Dịch vụ mã hóa và giải mã đối xứng sử dụng chuẩn mật mã xác thực <b>AES-256-GCM</b>
 * ({@code AES/GCM/NoPadding}) thông qua thư viện chuẩn Java Cryptography Architecture (JCA).
 * <p>
 * Đảm bảo đồng thời tính bí mật (Confidentiality) và tính toàn vẹn (Integrity) cho mật khẩu,
 * ghi chú trong kho Vault, khóa bí mật TOTP và nội dung tệp sao lưu {@code .svault}.
 * </p>
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
@Service
public class CryptoService {

    /** Chuẩn thuật toán AES kết hợp chế độ GCM không cần đệm (NoPadding). */
    private static final String ALGORITHM = "AES/GCM/NoPadding";

    /** Độ dài khóa chủ bắt buộc: 32 byte = 256 bit. */
    private static final int KEY_LENGTH_BYTES = 32;

    /** Độ dài vector khởi tạo (IV/Nonce): 12 byte = 96 bit (chuẩn NIST cho AES-GCM). */
    private static final int IV_LENGTH_BYTES = 12;

    /** Độ dài thẻ xác thực toàn vẹn (Authentication Tag): 128 bit = 16 byte. */
    private static final int TAG_LENGTH_BITS = 128;

    /** Độ dài tối thiểu của dữ liệu giải mã Base64: 12 byte IV + 16 byte AuthTag = 28 byte. */
    private static final int MIN_CIPHERTEXT_BYTES = IV_LENGTH_BYTES + (TAG_LENGTH_BITS / 8);

    private final SecretKeySpec key;
    private final SecureRandom random = new SecureRandom();

    /**
     * Khởi tạo dịch vụ mật mã từ khóa chủ Base64 cấu hình qua thuộc tính {@code app.crypto.master-key}.
     *
     * @param masterKey chuỗi Base64 đại diện cho khóa bí mật dài đúng 32 byte
     * @throws IllegalArgumentException nếu khóa trống, sai định dạng Base64 hoặc độ dài khác 32 byte
     */
    public CryptoService(@Value("${app.crypto.master-key}") String masterKey) {
        if (masterKey == null || masterKey.isBlank()) {
            throw new IllegalArgumentException(
                    "Chưa cấu hình biến môi trường APP_CRYPTO_MASTER_KEY (app.crypto.master-key).");
        }
        byte[] raw = Base64.getDecoder().decode(masterKey.trim());
        if (raw.length != KEY_LENGTH_BYTES) {
            throw new IllegalArgumentException("app.crypto.master-key must decode to 32 bytes");
        }
        this.key = new SecretKeySpec(raw, "AES");
    }

    /**
     * Mã hóa chuỗi văn bản rõ (UTF-8) sang chuỗi Base64 theo cấu trúc nhị phân:
     * {@code [IV (12 byte) || Ciphertext + AuthTag (16 byte)]}.
     *
     * @param plain chuỗi dữ liệu gốc cần mã hóa
     * @return chuỗi Base64 đã được mã hóa kèm IV ngẫu nhiên riêng biệt
     * @throws IllegalStateException nếu thao tác mã hóa JCA xảy ra lỗi
     */
    public String encrypt(String plain) {
        try {
            // Sinh mới IV ngẫu nhiên 12 byte cho từng lần mã hóa để chống trùng lặp bản mã
            byte[] iv = new byte[IV_LENGTH_BYTES];
            random.nextBytes(iv);

            Cipher cipher = Cipher.getInstance(ALGORITHM);
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_LENGTH_BITS, iv));
            byte[] cipherText = cipher.doFinal(plain.getBytes(StandardCharsets.UTF_8));

            // Ghép IV vào phần đầu của bản mã để phục vụ khôi phục khi giải mã
            byte[] output = new byte[iv.length + cipherText.length];
            System.arraycopy(iv, 0, output, 0, iv.length);
            System.arraycopy(cipherText, 0, output, iv.length, cipherText.length);
            return Base64.getEncoder().encodeToString(output);
        } catch (Exception e) {
            throw new IllegalStateException("Encryption failed", e);
        }
    }

    /**
     * Giải mã chuỗi Base64 và tự động kiểm tra thẻ xác thực GCM 128-bit.
     * Nếu dữ liệu bị thay đổi dù chỉ 1 bit hoặc sử dụng sai khóa chủ, JCA sẽ từ chối giải mã.
     *
     * @param encoded chuỗi Base64 chứa {@code [IV || Ciphertext + Tag]}
     * @return chuỗi văn bản rõ ban đầu theo bảng mã UTF-8
     * @throws IllegalStateException nếu chuỗi ngắn bất thường, bị giả mạo hoặc sai khóa chủ
     */
    public String decrypt(String encoded) {
        try {
            byte[] all = Base64.getDecoder().decode(encoded);
            if (all.length < MIN_CIPHERTEXT_BYTES) {
                throw new IllegalArgumentException("Ciphertext is too short");
            }

            byte[] iv = new byte[IV_LENGTH_BYTES];
            System.arraycopy(all, 0, iv, 0, IV_LENGTH_BYTES);

            byte[] cipherText = new byte[all.length - IV_LENGTH_BYTES];
            System.arraycopy(all, IV_LENGTH_BYTES, cipherText, 0, cipherText.length);

            Cipher cipher = Cipher.getInstance(ALGORITHM);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_LENGTH_BITS, iv));
            return new String(cipher.doFinal(cipherText), StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new IllegalStateException("Decryption failed", e);
        }
    }
}
