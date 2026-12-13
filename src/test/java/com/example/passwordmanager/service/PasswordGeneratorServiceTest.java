package com.example.passwordmanager.service;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Bộ kiểm thử đơn vị (JUnit 5) cho {@link PasswordGeneratorService}.
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
class PasswordGeneratorServiceTest {

    private final PasswordGeneratorService generator = new PasswordGeneratorService();

    @Test
    void generateRespectsLengthAllGroupsAndExcludesAmbiguousCharacters() {
        String pw = generator.generate(24, true, true, true, true);

        assertEquals(24, pw.length());
        assertTrue(pw.chars().anyMatch(Character::isUpperCase), "Phải có chữ hoa");
        assertTrue(pw.chars().anyMatch(Character::isLowerCase), "Phải có chữ thường");
        assertTrue(pw.chars().anyMatch(Character::isDigit), "Phải có chữ số");
        assertTrue(pw.chars().anyMatch(c -> !Character.isLetterOrDigit(c)), "Phải có ký tự đặc biệt");

        // Xác minh đã loại bỏ các ký tự dễ gây nhầm lẫn thị giác I, O, l, 0, 1
        assertFalse(pw.contains("I"));
        assertFalse(pw.contains("O"));
        assertFalse(pw.contains("l"));
        assertFalse(pw.contains("0"));
        assertFalse(pw.contains("1"));
    }

    @Test
    void generateRejectsOutOfBoundsLengthAndEmptyGroups() {
        assertThrows(IllegalArgumentException.class, () -> generator.generate(11, true, true, true, true));
        assertThrows(IllegalArgumentException.class, () -> generator.generate(65, true, true, true, true));
        assertThrows(IllegalArgumentException.class, () -> generator.generate(16, false, false, false, false));
    }
}
