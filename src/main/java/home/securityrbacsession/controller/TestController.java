package home.securityrbacsession.controller;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import java.util.Map;

@RestController
public class TestController {

    @PostMapping("/api/secure-data")
    public Map<String, Object> getSecureData(@RequestBody Map<String, Object> request) {
        return Map.of(
                "message", "CSRF protection worked!",
                "received", request,
                "timestamp", System.currentTimeMillis()
        );
    }
}
