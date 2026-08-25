package home.securityrbacsession.security.oauth2;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;

import java.io.Serial;
import java.io.Serializable;
import java.util.Collection;
import java.util.Map;

public class CustomOidcUser implements OidcUser, Serializable {
    @Serial
    private static final long serialVersionUID = 1L;
    
    private final Map<String, Object> attributes;
    private final Collection<? extends GrantedAuthority> authorities;
    private final String name;
    private final Map<String, Object> claims;
    private final OidcUserInfo userInfo;
    private final OidcIdToken idToken;

    public CustomOidcUser(OidcUser oidcUser, String username, Collection<? extends GrantedAuthority> authorities) {
        // Extract serializable data from the complex objects
        this.attributes = oidcUser.getAttributes();
        this.authorities = authorities;
        this.name = username;
        this.claims = oidcUser.getClaims();
        this.userInfo = oidcUser.getUserInfo();
        this.idToken = oidcUser.getIdToken();
    }

    @Override
    public Map<String, Object> getAttributes() {
        return attributes;
    }

    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        return authorities;
    }

    @Override
    public String getName() {
        return name;
    }

    @Override
    public Map<String, Object> getClaims() {
        return claims;
    }

    @Override
    public OidcUserInfo getUserInfo() {
        return userInfo;
    }

    @Override
    public OidcIdToken getIdToken() {
        return idToken;
    }

    // Additional methods to access user data
    public String getGoogleId() {
        return getAttribute("sub");
    }

    public String getGoogleEmail() {
        return getAttribute("email");
    }
}