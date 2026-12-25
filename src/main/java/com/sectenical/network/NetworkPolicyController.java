package com.sectenical.network;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;

@Controller
@RequestMapping("/admin/network-allowlist")
public class NetworkPolicyController {
    private final NetworkAllowlistRepository allowlist;
    public NetworkPolicyController(NetworkAllowlistRepository allowlist){this.allowlist=allowlist;}
    @GetMapping
    public String list(Model model){
        model.addAttribute("page","network-policy");
        model.addAttribute("allowlist",allowlist.findAll());
        return "network-allowlist";
    }
    @PostMapping
    public String create(@RequestParam String destination,
                         @RequestParam(required=false) Integer destinationPort,
                         @RequestParam(defaultValue="tcp") String protocol){
        allowlist.save(new NetworkAllowlist(destination,destinationPort,protocol));
        return "redirect:/admin/network-allowlist";
    }
}
