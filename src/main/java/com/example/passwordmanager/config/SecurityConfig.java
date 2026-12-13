package com.example.passwordmanager.config;

import com.example.passwordmanager.security.MfaEnforcementFilter;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

/**
 * Lớp cấu hình bảo mật trung tâm cho ứng dụng bằng Spring Security 6.
 * Quy định thuật toán băm mật khẩu (BCrypt), quy tắc phân quyền theo vai trò (RBAC),
 * luồng đăng nhập/đăng xuất, quản lý phiên làm việc và tích hợp bộ lọc bắt buộc MFA.
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
@Configuration
public class SecurityConfig {

    /**
     * Khởi tạo bộ mã hóa mật khẩu một chiều sử dụng thuật toán BCrypt với độ khó (strength) 12.
     * Được sử dụng để băm mật khẩu đăng nhập tài khoản và các mã khôi phục MFA dùng một lần.
     *
     * @return đối tượng {@link PasswordEncoder} sử dụng {@link BCryptPasswordEncoder}
     */
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(12);
    }

    /**
     * Vô hiệu hóa việc Servlet Container tự động đăng ký {@link MfaEnforcementFilter}.
     * Vì bộ lọc được gắn {@code @Component}, Spring Boot mặc định sẽ chạy nó ngoài chuỗi
     * Spring Security (trước khi có thông tin Authentication). Tắt đăng ký container giúp
     * bộ lọc chỉ chạy đúng 1 lần trong {@link SecurityFilterChain}.
     *
     * @param filter thể hiện của {@link MfaEnforcementFilter}
     * @return {@link FilterRegistrationBean} đã đặt {@code enabled = false}
     */
    @Bean
    public FilterRegistrationBean<MfaEnforcementFilter> disableContainerFilter(MfaEnforcementFilter filter) {
        FilterRegistrationBean<MfaEnforcementFilter> bean = new FilterRegistrationBean<>(filter);
        bean.setEnabled(false);
        return bean;
    }

    /**
     * Thiết lập chuỗi bộ lọc bảo mật HTTP cho toàn bộ ứng dụng.
     *
     * @param http      đối tượng cấu hình {@link HttpSecurity}
     * @param mfaFilter bộ lọc kiểm tra và bắt buộc xác minh MFA sau đăng nhập
     * @return chuỗi bộ lọc {@link SecurityFilterChain} đã biên dịch
     * @throws Exception nếu cấu hình Spring Security gặp lỗi
     */
    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http, MfaEnforcementFilter mfaFilter)
            throws Exception {
        http
                // 1. Cấu hình phân quyền truy cập URL theo vai trò (RBAC)
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/", "/register", "/css/**", "/js/**", "/images/**", "/login", "/mfa/verify")
                        .permitAll()
                        .requestMatchers("/admin/**").hasRole("ADMIN")
                        .requestMatchers("/user/security/**").hasAnyRole("USER", "ADMIN")
                        .requestMatchers("/user/**", "/tools/**", "/backup/**").hasRole("USER")
                        .anyRequest().authenticated()
                )
                // 2. Cấu hình đăng nhập qua biểu mẫu tùy biến (/login)
                .formLogin(form -> form
                        .loginPage("/login")
                        .defaultSuccessUrl("/", true)
                        .permitAll()
                )
                // 3. Cấu hình đăng xuất an toàn: hủy HttpSession và xóa ngữ cảnh xác thực
                .logout(logout -> logout
                        .logoutUrl("/logout")
                        .logoutSuccessUrl("/login?logout")
                        .invalidateHttpSession(true)
                        .clearAuthentication(true)
                        .permitAll()
                )
                // 4. Quản lý phiên: chống tấn công Session Fixation và giới hạn tối đa 2 phiên đồng thời
                .sessionManagement(session -> session
                        .sessionFixation(fix -> fix.changeSessionId())
                        .maximumSessions(2)
                );

        // 5. Gắn bộ lọc bắt buộc MFA ngay sau bước xác thực tên đăng nhập / mật khẩu
        http.addFilterAfter(mfaFilter, UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }
}
