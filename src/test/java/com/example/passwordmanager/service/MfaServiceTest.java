package com.example.passwordmanager.service;

import com.example.passwordmanager.entity.AppUser;
import com.example.passwordmanager.repository.AppUserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

/**
 * Bộ kiểm thử đơn vị (JUnit 5 + Mockito) cho {@link MfaService}:
 * xác minh tạo ảnh QR PNG qua thư viện ngoài Google ZXing, kích hoạt MFA sinh 8 mã dự phòng,
 * tiêu hủy mã dự phòng sau khi sử dụng một lần và tắt MFA an toàn.
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
class MfaServiceTest {

    private static final String TEST_KEY_32B =
            Base64.getEncoder().encodeToString("1234567890abcdef1234567890abcdef".getBytes());

    @Test
    void generateQrPngProducesValidPngSignature() throws Exception {
        AppUserRepository repo = mock(AppUserRepository.class);
        TotpService totp = new TotpService();
        CryptoService crypto = new CryptoService(TEST_KEY_32B);
        PasswordEncoder encoder = new BCryptPasswordEncoder(4);
        MfaService mfaService = new MfaService(repo, totp, crypto, encoder);

        byte[] png = mfaService.generateQrPng("dinh", totp.newSecret());

        assertTrue(png.length > 100);
        // Kiểm tra 4 byte chữ ký chuẩn của định dạng ảnh PNG: 0x89 'P' 'N' 'G'
        assertEquals((byte) 0x89, png[0]);
        assertEquals((byte) 'P', png[1]);
        assertEquals((byte) 'N', png[2]);
        assertEquals((byte) 'G', png[3]);
    }

    @Test
    void enableVerifyConsumeRecoveryCodeAndDisableMfa() {
        AppUserRepository repo = mock(AppUserRepository.class);
        TotpService totp = new TotpService();
        CryptoService crypto = new CryptoService(TEST_KEY_32B);
        PasswordEncoder encoder = new BCryptPasswordEncoder(4);
        MfaService mfaService = new MfaService(repo, totp, crypto, encoder);

        AppUser user = new AppUser();
        user.setUsername("dinh");

        String secret = totp.newSecret();
        String validOtp = totp.generate(secret, Instant.now().getEpochSecond() / 30);

        // 1. Kích hoạt MFA bằng mã OTP hợp lệ
        Optional<List<String>> recoveryOpt = mfaService.enableMfa(user, secret, validOtp);
        assertTrue(recoveryOpt.isPresent());
        List<String> recoveryCodes = recoveryOpt.get();
        assertEquals(8, recoveryCodes.size());
        assertTrue(user.isMfaEnabled());
        assertNotEquals(secret, user.getMfaSecret(), "Secret TOTP lưu DB phải được mã hóa AES-GCM");

        // 2. Xác minh bằng mã dự phòng đầu tiên (chỉ dùng được 1 lần duy nhất)
        String firstRecovery = recoveryCodes.get(0);
        assertTrue(mfaService.verifyMfaOrRecovery(user, firstRecovery));
        assertFalse(mfaService.verifyMfaOrRecovery(user, firstRecovery),
                "Mã dự phòng đã sử dụng phải bị hủy ngay lập tức");

        // 3. Tắt MFA bằng mã OTP hiện tại
        String otpNow = totp.generate(secret, Instant.now().getEpochSecond() / 30);
        assertTrue(mfaService.disableMfa(user, otpNow));
        assertFalse(user.isMfaEnabled());
        assertNull(user.getMfaSecret());
        assertNull(user.getMfaRecoveryHashes());
    }
}
