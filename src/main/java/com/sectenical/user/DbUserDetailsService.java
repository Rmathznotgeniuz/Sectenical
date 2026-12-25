package com.sectenical.user;

import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.*;
import org.springframework.stereotype.Service;

@Service
public class DbUserDetailsService implements UserDetailsService {
    private final AppUserRepository users;
    public DbUserDetailsService(AppUserRepository users){this.users=users;}
    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        AppUser user=users.findByUsername(username)
            .orElseThrow(()->new UsernameNotFoundException("Unknown user"));
        var authorities=user.getRoles().stream()
            .map(role->new SimpleGrantedAuthority("ROLE_"+role.getName()))
            .toList();
        return new org.springframework.security.core.userdetails.User(
            user.getUsername(),user.getPasswordHash(),user.isEnabled(),true,true,true,authorities);
    }
}
