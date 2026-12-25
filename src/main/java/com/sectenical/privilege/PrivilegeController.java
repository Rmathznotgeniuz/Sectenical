package com.sectenical.privilege;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;

@Controller
@RequestMapping("/admin/privilege")
public class PrivilegeController {
    private final PrivilegeBaselineRepository baselines;
    public PrivilegeController(PrivilegeBaselineRepository baselines){this.baselines=baselines;}
    @GetMapping
    public String list(Model model){
        model.addAttribute("page","privilege-admin");
        model.addAttribute("baselines",baselines.findAll());
        return "privilege-admin";
    }
    @PostMapping
    public String create(@RequestParam String account,@RequestParam String approvedRole,
                         @RequestParam(defaultValue="") String allowedHosts,
                         @RequestParam(defaultValue="") String allowedExecutables){
        if(baselines.findByAccount(account).isPresent()) throw new IllegalArgumentException("Baseline already exists");
        baselines.save(new PrivilegeBaseline(account,approvedRole,allowedHosts,allowedExecutables));
        return "redirect:/admin/privilege";
    }
}
