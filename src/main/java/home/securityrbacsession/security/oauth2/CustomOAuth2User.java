
package home.securityrbacsession.security.oauth2;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.core.user.OAuth2User;

import java.io.Serializable;
import java.util.Collection;
import java.util.Map;

public class CustomOAuth2User implements OAuth2User, Serializable {
    private static final long serialVersionUID = 1L;

    private final Map<String, Object> attributes;
    private final Collection<? extends GrantedAuthority> authorities;
    private final String name;

    public CustomOAuth2User(OAuth2User oauth2User, String username, Collection<? extends GrantedAuthority> authorities) {
        this.attributes = oauth2User.getAttributes();
        this.authorities = authorities;
        this.name = username;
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

    // Additional methods to access user data
    public String getGoogleId() {
        return getAttribute("sub");
    }

    public String getGoogleEmail() {
        return getAttribute("email");
    }
}