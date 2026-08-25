package home.securityrbacsession.security.util;

import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Utility component for extracting client IP addresses from HTTP requests.
 * Takes into account various headers set by proxies and load balancers.
 */
@Component
public class ClientIpResolver {
    
    private static final Logger logger = LoggerFactory.getLogger(ClientIpResolver.class);
    
    /**
     * Extracts the client IP address from the request using common proxy headers.
     * 
     * @param request The HTTP servlet request
     * @return The client's IP address
     */
    public String getClientIp(HttpServletRequest request) {
        // Try X-Forwarded-For header first (common in proxy setups)
        String xForwardedFor = request.getHeader("X-Forwarded-For");
        if (xForwardedFor != null && !xForwardedFor.isEmpty()) {
            // In case of multiple proxies, the first IP is the original client
            String clientIp = xForwardedFor.split(",")[0].trim();
            logger.debug("Client IP from X-Forwarded-For: {}", clientIp);
            return clientIp;
        }
        
        // Try X-Real-IP header (commonly set by NGINX)
        String xRealIp = request.getHeader("X-Real-IP");
        if (xRealIp != null && !xRealIp.isEmpty()) {
            logger.debug("Client IP from X-Real-IP: {}", xRealIp);
            return xRealIp;
        }
        
        // Try Proxy-Client-IP header
        String proxyClientIp = request.getHeader("Proxy-Client-IP");
        if (proxyClientIp != null && !proxyClientIp.isEmpty() && !"unknown".equalsIgnoreCase(proxyClientIp)) {
            logger.debug("Client IP from Proxy-Client-IP: {}", proxyClientIp);
            return proxyClientIp;
        }
        
        // Try WL-Proxy-Client-IP header (WebLogic)
        String wlProxyClientIp = request.getHeader("WL-Proxy-Client-IP");
        if (wlProxyClientIp != null && !wlProxyClientIp.isEmpty() && !"unknown".equalsIgnoreCase(wlProxyClientIp)) {
            logger.debug("Client IP from WL-Proxy-Client-IP: {}", wlProxyClientIp);
            return wlProxyClientIp;
        }
        
        // Fallback to remote address
        String remoteAddr = request.getRemoteAddr();
        logger.debug("Client IP from remote address: {}", remoteAddr);
        return remoteAddr;
    }
}