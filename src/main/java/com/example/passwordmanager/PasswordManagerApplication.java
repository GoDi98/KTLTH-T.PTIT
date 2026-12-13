package com.example.passwordmanager;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Lớp điểm khởi chạy chính (Entry Point) của ứng dụng SecureVault – Password Manager.
 * Kích hoạt cơ chế tự động cấu hình (Auto-Configuration), quét thành phần (Component Scan)
 * và khởi động máy chủ web nhúng Tomcat của Spring Boot.
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
@SpringBootApplication
public class PasswordManagerApplication {

    /**
     * Phương thức main khởi động ứng dụng Spring Boot.
     *
     * @param args các tham số dòng lệnh truyền vào khi khởi chạy
     */
    public static void main(String[] args) {
        SpringApplication.run(PasswordManagerApplication.class, args);
    }
}
