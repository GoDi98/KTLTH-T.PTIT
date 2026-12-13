package com.example.passwordmanager.service;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Bộ kiểm thử đơn vị (JUnit 5) cho {@link PasswordStrengthService},
 * bao gồm kiểm tra lỗi regex phát hiện chuỗi ký tự lặp nằm bên trong mật khẩu.
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
class PasswordStrengthServiceTest {

    private final PasswordStrengthService service = new PasswordStrengthService();

    @Test
    void evaluateEmptyPasswordReturnsZero() {
        var result = service.evaluate("");
        assertEquals(0, result.score());
        assertEquals("Chưa có mật khẩu", result.level());
    }

    @Test
    void evaluateWeakCommonPasswordGetsPenalized() {
        var result = service.evaluate("password123456");
        assertTrue(result.score() < 40, "Mật khẩu chứa mẫu phổ biến phải bị trừ điểm mạnh");
        assertEquals("Yếu", result.level());
    }

    @Test
    void evaluateDetectsRepeatedCharsInsideLongerPassword() {
        // So sánh 2 mật khẩu cùng nhóm ký tự và độ dài, một cái có 'aaaa' lặp ở giữa
        var withoutRepeat = service.evaluate("MyStr0ng!Key");
        var withRepeat = service.evaluate("MyStr0ng!aaaa");

        assertTrue(withRepeat.score() < withoutRepeat.score(),
                "Chuỗi 4 ký tự lặp liên tiếp bên trong mật khẩu phải bị trừ 15 điểm");
    }

    @Test
    void evaluateVeryStrongPasswordReachesMaxScore() {
        var result = service.evaluate("K9#mP4!vQ7@xR2$wZ8");
        assertEquals(100, result.score());
        assertEquals("Rất mạnh", result.level());
    }
}
