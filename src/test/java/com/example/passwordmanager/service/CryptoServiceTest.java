package com.example.passwordmanager.service;

import org.junit.jupiter.api.Test;

import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Bộ kiểm thử đơn vị (JUnit 5) cho {@link CryptoService}:
 * kiểm tra mã hóa/giải mã AES-256-GCM, tính ngẫu nhiên của IV,
 * phát hiện giả mạo dữ liệu (Authentication Tag) và xác thực độ dài khóa chủ.
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
class CryptoServiceTest {

    /** Khóa thử nghiệm đúng 32 byte mã hóa Base64 (chỉ dùng cho unit test). */
    private static final String TEST_KEY_32B =
            Base64.getEncoder().encodeToString("0123456789abcdef0123456789abcdef".getBytes());

    @Test
    void encryptAndDecryptRoundTripWithUnicode() {
        CryptoService crypto = new CryptoService(TEST_KEY_32B);
        String original = "MậtKhẩuSiêuMạnh@#2026!🔐";

        String encrypted = crypto.encrypt(original);
        assertNotEquals(original, encrypted);
        assertEquals(original, crypto.decrypt(encrypted));
    }

    @Test
    void encryptProducesDifferentCiphertextsForSamePlaintext() {
        CryptoService crypto = new CryptoService(TEST_KEY_32B);
        String first = crypto.encrypt("SameSecret123!");
        String second = crypto.encrypt("SameSecret123!");

        // Mỗi lần mã hóa sinh IV 12 byte ngẫu nhiên riêng nên bản mã phải khác nhau
        assertNotEquals(first, second);
        assertEquals("SameSecret123!", crypto.decrypt(first));
        assertEquals("SameSecret123!", crypto.decrypt(second));
    }

    @Test
    void decryptFailsWhenCiphertextIsTampered() {
        CryptoService crypto = new CryptoService(TEST_KEY_32B);
        byte[] raw = Base64.getDecoder().decode(crypto.encrypt("IntegrityCheck!"));
        // Lật 1 bit ở byte cuối để mô phỏng dữ liệu bị giả mạo
        raw[raw.length - 1] ^= 0x01;
        String tampered = Base64.getEncoder().encodeToString(raw);

        assertThrows(IllegalStateException.class, () -> crypto.decrypt(tampered));
    }

    @Test
    void constructorRejectsInvalidKeyLengthOrBlank() {
        String shortKey = Base64.getEncoder().encodeToString("only16byteskey!!".getBytes());
        assertThrows(IllegalArgumentException.class, () -> new CryptoService(shortKey));
        assertThrows(IllegalArgumentException.class, () -> new CryptoService(""));
    }
}
