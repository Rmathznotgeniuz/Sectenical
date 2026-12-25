package com.sectenical.user;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.password.PasswordEncoder;

@Configuration
public class DatabaseUserInitializer {
    @Bean
    CommandLineRunner initializeApplicationUsers(
        AppUserRepository users,AppRoleRepository roles,PasswordEncoder encoder,
        @Value("${SECTENICAL_ADMIN_USERNAME:}") String adminName,
        @Value("${SECTENICAL_ADMIN_PASSWORD:}") String adminPassword,
        @Value("${SECTENICAL_ANALYST_USERNAME:}") String analystName,
        @Value("${SECTENICAL_ANALYST_PASSWORD:}") String analystPassword){
        return args->{
            AppRole adminRole=roles.findByName("ADMIN").orElseGet(()->roles.save(new AppRole("ADMIN")));
            AppRole analystRole=roles.findByName("SECURITY_ANALYST").orElseGet(()->roles.save(new AppRole("SECURITY_ANALYST")));
            if(!adminName.isBlank()&&!adminPassword.isBlank()&&users.findByUsername(adminName).isEmpty()){
                AppUser admin=new AppUser(adminName,encoder.encode(adminPassword));
                admin.addRole(adminRole);users.save(admin);
            }
            if(!analystName.isBlank()&&!analystPassword.isBlank()&&users.findByUsername(analystName).isEmpty()){
                AppUser analyst=new AppUser(analystName,encoder.encode(analystPassword));
                analyst.addRole(analystRole);users.save(analyst);
            }
        };
    }
}
