package home.securityrbacsession.controller;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.Authentication;

import java.util.Enumeration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/debug")
public class SessionDebugController {

    private static final String SPRING_SECURITY_CONTEXT = "SPRING_SECURITY_CONTEXT";
    private static final String SPRING_SECURITY_SAVED_REQUEST = "SPRING_SECURITY_SAVED_REQUEST";
    private static final String NO_SESSION_MESSAGE = "No session found";
    private static final String[] GOOGLE_ATTRIBUTE_KEYS = {
            "sub", "email", "email_verified", "name", "given_name", "family_name", "picture", "locale"
    };

    @GetMapping("/session")
    public ResponseEntity<Map<String, Object>> debugSession(HttpServletRequest request) {
        Map<String, Object> sessionInfo = new HashMap<>();
        HttpSession session = getSession(request);

        if (session != null) {
            addBasicSessionInfo(session, sessionInfo);
            addSessionAttributes(session, sessionInfo);
        } else {
            sessionInfo.put("message", NO_SESSION_MESSAGE);
        }

        return ResponseEntity.ok(sessionInfo);
    }

    @GetMapping("/saved-request")
    public ResponseEntity<String> debugSavedRequest(HttpServletRequest request) {
        HttpSession session = getSession(request);
        if (session != null) {
            Object savedRequest = session.getAttribute(SPRING_SECURITY_SAVED_REQUEST);
            if (savedRequest != null) {
                return ResponseEntity.ok("Saved request type: " + savedRequest.getClass().getName() +
                        "\nContent: " + savedRequest.toString());
            }
        }
        return ResponseEntity.ok("No saved request found");
    }

    @GetMapping("/user")
    public ResponseEntity<Map<String, Object>> debugCurrentUser(HttpServletRequest request) {
        Map<String, Object> userInfo = new HashMap<>();
        HttpSession session = getSession(request);

        if (session != null) {
            Object securityContext = session.getAttribute(SPRING_SECURITY_CONTEXT);
            Map<String, Object> customUserDetails = extractCustomUserDetails(securityContext);
            userInfo.putAll(customUserDetails);
        } else {
            userInfo.put("message", NO_SESSION_MESSAGE);
        }

        return ResponseEntity.ok(userInfo);
    }

    private HttpSession getSession(HttpServletRequest request) {
        return request.getSession(false);
    }

    private void addBasicSessionInfo(HttpSession session, Map<String, Object> sessionInfo) {
        sessionInfo.put("sessionId", session.getId());
        sessionInfo.put("creationTime", session.getCreationTime());
        sessionInfo.put("lastAccessedTime", session.getLastAccessedTime());
    }

    private void addSessionAttributes(HttpSession session, Map<String, Object> sessionInfo) {
        Enumeration<String> attributeNames = session.getAttributeNames();
        Map<String, Object> attributes = new HashMap<>();

        while (attributeNames.hasMoreElements()) {
            String name = attributeNames.nextElement();
            Object value = session.getAttribute(name);
            processSessionAttribute(name, value, attributes);
        }

        sessionInfo.put("attributes", attributes);
    }

    private void processSessionAttribute(String name, Object value, Map<String, Object> attributes) {
        if (SPRING_SECURITY_CONTEXT.equals(name)) {
            attributes.put(name, value != null ? value.toString() : "null");
            Map<String, Object> customUserDetails = extractCustomUserDetails(value);
            if (!customUserDetails.isEmpty()) {
                attributes.put("customUserDetails", customUserDetails);
            }
        } else if (SPRING_SECURITY_SAVED_REQUEST.equals(name)) {
            attributes.put(name, "SavedRequest: " + value.toString());
        } else {
            attributes.put(name, value != null ? value.toString() : "null");
        }
    }

    private Map<String, Object> extractCustomUserDetails(Object securityContext) {
        Map<String, Object> userDetails = new HashMap<>();

        try {
            Object principal = extractPrincipalFromSecurityContext(securityContext);
            if (principal != null) {
                extractUserDetailsFromPrincipal(principal, userDetails);
            }
        } catch (Exception e) {
            userDetails.put("extractionError", "Failed to extract user details: " + e.getMessage());
        }

        return userDetails;
    }

    private Object extractPrincipalFromSecurityContext(Object securityContext) throws Exception {
        if (securityContext instanceof SecurityContext context) {
            Authentication authentication = context.getAuthentication();
            return authentication != null ? authentication.getPrincipal() : null;
        }
        return null;
    }

    private void extractUserDetailsFromPrincipal(Object principal, Map<String, Object> userDetails) {
        if (principal instanceof home.securityrbacsession.security.oauth2.CustomOidcUser) {
            extractCustomOidcUserDetails((home.securityrbacsession.security.oauth2.CustomOidcUser) principal, userDetails);
        } else if (principal instanceof home.securityrbacsession.security.oauth2.CustomOAuth2User) {
            extractCustomOAuth2UserDetails((home.securityrbacsession.security.oauth2.CustomOAuth2User) principal, userDetails);
        } else {
            userDetails.put("userType", principal.getClass().getSimpleName());
            userDetails.put("principalString", principal.toString());
        }
    }

    private void extractCustomOidcUserDetails(home.securityrbacsession.security.oauth2.CustomOidcUser customUser, Map<String, Object> userDetails) {
        userDetails.put("userType", "CustomOidcUser");
        addBasicUserInfo(customUser, userDetails);
        addAuthorities(customUser, userDetails);
        addGoogleAttributes(customUser.getAttributes(), userDetails);
        addOidcSpecificInfo(customUser, userDetails);
    }

    private void extractCustomOAuth2UserDetails(home.securityrbacsession.security.oauth2.CustomOAuth2User customUser, Map<String, Object> userDetails) {
        userDetails.put("userType", "CustomOAuth2User");
        addBasicUserInfo(customUser, userDetails);
        addAuthorities(customUser, userDetails);
    }

    private void addBasicUserInfo(Object customUser, Map<String, Object> userDetails) {
        try {
            java.lang.reflect.Method getNameMethod = customUser.getClass().getMethod("getName");
            java.lang.reflect.Method getGoogleIdMethod = customUser.getClass().getMethod("getGoogleId");
            java.lang.reflect.Method getGoogleEmailMethod = customUser.getClass().getMethod("getGoogleEmail");

            userDetails.put("name", getNameMethod.invoke(customUser));
            userDetails.put("googleId", getGoogleIdMethod.invoke(customUser));
            userDetails.put("googleEmail", getGoogleEmailMethod.invoke(customUser));
        } catch (Exception e) {
            userDetails.put("basicInfoError", "Failed to extract basic info: " + e.getMessage());
        }
    }

    private void addAuthorities(Object customUser, Map<String, Object> userDetails) {
        try {
            java.lang.reflect.Method getAuthoritiesMethod = customUser.getClass().getMethod("getAuthorities");
            Object authorities = getAuthoritiesMethod.invoke(customUser);

            if (authorities != null) {
                @SuppressWarnings("unchecked")
                List<String> authorityList = ((java.util.Collection<?>) authorities).stream()
                        .map(auth -> {
                            try {
                                return (String) auth.getClass().getMethod("getAuthority").invoke(auth);
                            } catch (Exception e) {
                                return auth.toString();
                            }
                        })
                        .collect(java.util.stream.Collectors.toList());
                userDetails.put("authorities", authorityList);
            }
        } catch (Exception e) {
            userDetails.put("authoritiesError", "Failed to extract authorities: " + e.getMessage());
        }
    }

    private void addGoogleAttributes(Map<String, Object> userAttributes, Map<String, Object> userDetails) {
        if (userAttributes != null) {
            Map<String, Object> filteredAttributes = new HashMap<>();
            for (String key : GOOGLE_ATTRIBUTE_KEYS) {
                if (userAttributes.containsKey(key)) {
                    filteredAttributes.put(key, userAttributes.get(key));
                }
            }
            userDetails.put("googleAttributes", filteredAttributes);
        }
    }

    private void addOidcSpecificInfo(home.securityrbacsession.security.oauth2.CustomOidcUser customUser, Map<String, Object> userDetails) {
        if (customUser.getIdToken() != null) {
            userDetails.put("hasIdToken", true);
            userDetails.put("idTokenIssuer", customUser.getIdToken().getIssuer());
            userDetails.put("idTokenSubject", customUser.getIdToken().getSubject());
        }

        if (customUser.getUserInfo() != null) {
            userDetails.put("hasUserInfo", true);
        }
    }
}