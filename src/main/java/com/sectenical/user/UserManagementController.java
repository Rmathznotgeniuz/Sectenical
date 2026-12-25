package com.sectenical.user;

import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;

@Controller
@RequestMapping("/admin/users")
public class UserManagementController {
    private final AppUserRepository users;
    private final AppRoleRepository roles;
    private final PasswordEncoder encoder;
    public UserManagementController(AppUserRepository users,AppRoleRepository roles,PasswordEncoder encoder){
        this.users=users;this.roles=roles;this.encoder=encoder;
    }
    @GetMapping
    public String list(Model model){
        model.addAttribute("page","users");
        model.addAttribute("users",users.findAll());
        model.addAttribute("roles",roles.findAll());
        return "admin-users";
    }
    @PostMapping
    public String create(@RequestParam String username,@RequestParam String password,@RequestParam String role){
        if(users.findByUsername(username).isPresent()) throw new IllegalArgumentException("Username already exists");
        AppRole appRole=roles.findByName(role).orElseThrow();
        AppUser user=new AppUser(username,encoder.encode(password));
        user.addRole(appRole);users.save(user);
        return "redirect:/admin/users";
    }
    @PostMapping("/{id}/disable")
    public String disable(@PathVariable Long id){
        AppUser user=users.findById(id).orElseThrow();
        user.setEnabled(false);users.save(user);
        return "redirect:/admin/users";
    }
    @PostMapping("/{id}/role")
    public String setRole(@PathVariable Long id,@RequestParam String role){
        AppUser user=users.findById(id).orElseThrow();
        AppRole appRole=roles.findByName(role).orElseThrow();
        user.setRoles(new java.util.HashSet<>());
        user.addRole(appRole);
        users.save(user);
        return "redirect:/admin/users";
    }
}
