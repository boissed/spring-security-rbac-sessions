package home.securityrbacsession.security.filter;

import home.securityrbacsession.security.util.ClientIpResolver;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import java.io.IOException;

@Component
public class IpValidationFilter {

    private final ClientIpResolver clientIpResolver;

    public IpValidationFilter(ClientIpResolver clientIpResolver) {
        this.clientIpResolver = clientIpResolver;
    }

    public OncePerRequestFilter ipValidationFilter() { // Return specific type instead of Filter interface
        return new OncePerRequestFilter() {
            @Override
            protected void doFilterInternal(HttpServletRequest request,
                                            HttpServletResponse response,
                                            FilterChain filterChain) throws ServletException, IOException {
                HttpSession session = request.getSession(false);
                if (session != null && session.getAttribute("clientIp")!=null) {
                    String storedIp = (String) session.getAttribute("clientIp");
                    String currentIp = clientIpResolver.getClientIp(request);

                    if (storedIp != null && !storedIp.equals(currentIp)) {
                        // IP mismatch, invalidate session
                        session.invalidate();
                        response.sendRedirect("/login?invalid");
                        return;
                    }
                }

                filterChain.doFilter(request, response);
            }
        };
    }
}