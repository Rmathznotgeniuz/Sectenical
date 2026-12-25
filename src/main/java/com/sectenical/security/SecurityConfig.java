package com.sectenical.security;

import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import com.sectenical.user.DbUserDetailsService;

@Configuration
@EnableMethodSecurity
public class SecurityConfig {
    private final DbUserDetailsService userDetailsService;
    private final TelemetryApiKeyFilter telemetryApiKeyFilter;
    public SecurityConfig(DbUserDetailsService userDetailsService,TelemetryApiKeyFilter telemetryApiKeyFilter){
        this.userDetailsService=userDetailsService;
        this.telemetryApiKeyFilter=telemetryApiKeyFilter;
    }
    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http.csrf(csrf -> csrf.ignoringRequestMatchers("/api/telemetry/**"))
            .addFilterBefore(telemetryApiKeyFilter,UsernamePasswordAuthenticationFilter.class)
            .userDetailsService(userDetailsService)
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/css/**", "/js/**", "/images/sectenical-logo.png", "/actuator/health", "/login").permitAll()
                .requestMatchers("/api/telemetry/**").hasRole("TELEMETRY")
                .requestMatchers("/admin/**", "/config/**", "/approvals/**", "/rules/**").hasRole("ADMIN")
                .anyRequest().hasAnyRole("ADMIN", "SECURITY_ANALYST"))
            .formLogin(form -> form.loginPage("/login").defaultSuccessUrl("/", true).permitAll())
            .logout(logout -> logout.logoutSuccessUrl("/login?logout").permitAll());
        return http.build();
    }

    @Bean
    FilterRegistrationBean<TelemetryApiKeyFilter> telemetryApiKeyFilterRegistration(TelemetryApiKeyFilter filter) {
        FilterRegistrationBean<TelemetryApiKeyFilter> registration=new FilterRegistrationBean<>(filter);
        registration.setEnabled(false);
        return registration;
    }

    @Bean
    PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

}
