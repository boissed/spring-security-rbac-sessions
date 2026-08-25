
package home.springproject1.service;

import org.jooq.DSLContext;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.stream.Collectors;

import home.generated.jooq.tables.records.UsersRecord;

@Service
public class CustomUserDetailsService implements UserDetailsService {

    private final UserService userService;

    public CustomUserDetailsService(UserService userService) {
        this.userService = userService;
    }

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        // Use UserService instead of direct database access
        UsersRecord userRecord = userService.findByEmail(username);

        if (userRecord == null) {
            throw new UsernameNotFoundException("User not found: " + username);
        }

        // Get user roles through UserService
        List<String> roles = userService.findRolesByUserId(userRecord.getId());

        // Convert roles to authorities
        List<GrantedAuthority> authorities = roles.stream()
                .map(SimpleGrantedAuthority::new)
                .collect(Collectors.toList());

        return User.builder()
                .username(userRecord.getEmail())
                .password(userRecord.getPassword())
                .authorities(authorities)
                .build();
    }
}