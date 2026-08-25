package home.securityrbacsession.controller;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
public class LoginController {

    @GetMapping("/")
    public String home() {
        return "redirect:/login"; // Redirect root to login page
    }
    
    @GetMapping("/login")
    public String loginPage() {
        return "login"; // This will use login.html from templates directory
    }
    
    @GetMapping("/login-error")
    public String loginError(Model model) {
        model.addAttribute("loginError", true);
        return "login";
    }
    
    @GetMapping("/dashboard")
    public String dashboard() {
        return "dashboard"; // Protected page that requires authentication
    }
}
