package home.securityrbacsession.controller;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.security.web.csrf.CsrfToken;

@RestController
public class CsrfController {

    @GetMapping("/csrf")
    public CsrfToken csrf(CsrfToken token) {
        // Spring Security automatically injects the CsrfToken
        // This returns JSON with: token, headerName, parameterName
        return token;
    }
}