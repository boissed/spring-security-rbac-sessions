package home.securityrbacsession.config;

import home.generated.jooq.tables.records.UsersRecord;
import home.securityrbacsession.security.filter.IpValidationFilter;
import home.securityrbacsession.security.oauth2.CustomOAuth2User;
import home.securityrbacsession.security.oauth2.CustomOidcUser;
import home.securityrbacsession.security.util.ClientIpResolver;
import home.securityrbacsession.service.UserService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.context.ApplicationListener;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.event.InteractiveAuthenticationSuccessEvent;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.session.HttpSessionEventPublisher;
import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.session.jdbc.config.annotation.web.http.EnableJdbcHttpSession;
import org.springframework.session.security.SpringSessionBackedSessionRegistry;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationSuccessHandler;

import java.util.Arrays;
import java.util.Collection;
import java.util.List;

@Configuration
@EnableWebSecurity
@EnableMethodSecurity(prePostEnabled = true)
@EnableJdbcHttpSession
public class SecurityConfig {
    private final FindByIndexNameSessionRepository<?> sessionRepository;
    private final IpValidationFilter ipValidationFilter;
    private final ClientIpResolver clientIpResolver;
    private final UserService userService;
    private final OAuth2UserService<OAuth2UserRequest, OAuth2User> customOAuth2UserService;
    private final OAuth2UserService<OidcUserRequest, OidcUser> customOidcUserService;

    public SecurityConfig(FindByIndexNameSessionRepository<?> sessionRepository,
                          IpValidationFilter ipValidationFilter,
                          ClientIpResolver clientIpResolver, UserService userService) {
        this.sessionRepository = sessionRepository;
        this.ipValidationFilter = ipValidationFilter;
        this.clientIpResolver = clientIpResolver;
        this.userService = userService;
        this.customOAuth2UserService = createCustomOAuth2UserService();
        this.customOidcUserService = createCustomOidcUserService(); // Add this line
    }

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        return http
                // Use the injected filter component
                .addFilterBefore(ipValidationFilter.ipValidationFilter(), UsernamePasswordAuthenticationFilter.class)

                // Add CORS configuration
                // For the moment don't need cors setting since we have same-origin requests
                // (Thymeleaf an spring boot reside in the same domain http://localhost:8080)
                .cors(cors -> cors.configurationSource(corsConfigurationSource()))

                // Enable CSRF protection with cookie-based token repository
                // recent versions of Spring Security, has HttpOnly enabled by default `CookieCsrfTokenRepository`
                .csrf(csrf -> csrf
                        .csrfTokenRepository(new CookieCsrfTokenRepository()))

                // Configure authorization rules
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/api/public/**", "/", "/error", "/favicon.ico", "/csrf").permitAll()
                        .requestMatchers("/login", "/login-error").permitAll()
                        .requestMatchers("/css/**", "/js/**", "/images/**").permitAll()
                        .requestMatchers("/debug/**").permitAll()
                        .requestMatchers("/api/admin/**").hasRole("ADMIN")
                        .anyRequest().authenticated())

                // Configure form login
                .formLogin(form -> form
                        .loginPage("/login")
                        .loginProcessingUrl("/login")
                        .failureUrl("/login-error")
                        .permitAll()
                        .defaultSuccessUrl("/dashboard", true))

                // Configure logout
                .logout(logout -> logout
                        .logoutUrl("/logout")
                        .logoutSuccessUrl("/login?logout")
                        .invalidateHttpSession(true)
                        .deleteCookies("SESSION"))

                // Configure session management
                .sessionManagement(session -> session
                        .maximumSessions(2) // Limit to 2 concurrent sessions per user
                        .sessionRegistry(sessionRegistry())
                        .maxSessionsPreventsLogin(false) // Don't prevent login, just expire oldest session
                        .expiredUrl("/login?expired"))

                // Configure headers
                .headers(headers -> headers
                        .frameOptions(frameOptions -> frameOptions.deny())
                        .contentSecurityPolicy(csp -> csp
                                .policyDirectives("default-src 'self'; script-src 'self' https://trusted-cdn.com")))

                // Configure OAuth2 login (Google)
                .oauth2Login(oauth2 -> oauth2
                        .loginPage("/login")
                        .successHandler(oAuth2AuthenticationSuccessHandler())
                        .userInfoEndpoint(userInfo -> userInfo
                                .userService(customOAuth2UserService)
                                .oidcUserService(customOidcUserService)))
                .build();
    }

    @Bean
    public AuthenticationSuccessHandler oAuth2AuthenticationSuccessHandler() {
        SimpleUrlAuthenticationSuccessHandler handler = new SimpleUrlAuthenticationSuccessHandler();
        handler.setDefaultTargetUrl("/dashboard");
        handler.setAlwaysUseDefaultTargetUrl(true);
        return handler;
    }

    // Session IP storage on successful authentication
    @Bean
    public ApplicationListener<InteractiveAuthenticationSuccessEvent> onAuthenticationSuccess() {
        return event -> {
            HttpServletRequest request = ((ServletRequestAttributes) RequestContextHolder.currentRequestAttributes()).getRequest();
            HttpSession session = request.getSession();
            session.setAttribute("clientIp", clientIpResolver.getClientIp(request)
            );
        };
    }

    @Bean
    public SpringSessionBackedSessionRegistry<?> sessionRegistry() {
        return new SpringSessionBackedSessionRegistry<>(this.sessionRepository);
    }

    private OAuth2UserService<OidcUserRequest, OidcUser> createCustomOidcUserService() {
        OidcUserService delegate = new OidcUserService();

        return userRequest -> {
            System.out.println("=== CUSTOM OIDC SERVICE CALLED ===");
            OidcUser oidcUser = delegate.loadUser(userRequest);
            String email = oidcUser.getAttribute("email");
            System.out.println("Processing OIDC user: " + email);

            UsersRecord localUser = userService.findOrCreateUser(email, oidcUser);
            List<String> userRoles = getOrAssignDefaultRoles(localUser.getId());

            // Create authorities from roles using SimpleGrantedAuthority
            Collection<GrantedAuthority> authorities = userRoles.stream()
                    .map(SimpleGrantedAuthority::new)
                    .collect(java.util.stream.Collectors.toList());

            return new CustomOidcUser(oidcUser, localUser.getEmail(), authorities);
        };
    }

    private OAuth2UserService<OAuth2UserRequest, OAuth2User> createCustomOAuth2UserService() {
        DefaultOAuth2UserService delegate = new DefaultOAuth2UserService();

        return userRequest -> {
            System.out.println("=== CUSTOM OAUTH2 SERVICE CALLED ===");
            OAuth2User oAuth2User = delegate.loadUser(userRequest);
            String email = oAuth2User.getAttribute("email");
            System.out.println("Processing OAuth2 user: " + email);

            UsersRecord localUser = userService.findOrCreateUser(email, oAuth2User);
            List<String> userRoles = getOrAssignDefaultRoles(localUser.getId());

            // Create authorities from roles using SimpleGrantedAuthority
            Collection<GrantedAuthority> authorities = userRoles.stream()
                    .map(SimpleGrantedAuthority::new)
                    .collect(java.util.stream.Collectors.toList());

            return new CustomOAuth2User(oAuth2User, localUser.getEmail(), authorities);
        };
    }


    private List<String> getOrAssignDefaultRoles(Integer userId) {
        List<String> roles = userService.findRolesByUserId(userId);
        return roles.isEmpty() ? Arrays.asList("ROLE_USER", "ROLE_OAUTH2_USER") : roles;
    }

    private UserDetails createUserDetails(UsersRecord localUser, List<String> roles) {
        return User.builder()
                .username(localUser.getEmail())
                .password(localUser.getPassword())
                .authorities(roles.toArray(new String[0]))
                .build();
    }

    @Bean
    public OAuth2UserService<OAuth2UserRequest, OAuth2User> oAuth2UserService() {
        return customOAuth2UserService;
    }

    @Bean
    public HttpSessionEventPublisher httpSessionEventPublisher() {
        return new HttpSessionEventPublisher();
    }

    // For the moment don't need cors setting since we have same-origin requests
    // (Thymeleaf a spring boot reside in the same domain http://localhost:8080)
    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration configuration = new CorsConfiguration();
        configuration.setAllowedOrigins(List.of("http://localhost:8080"));
        configuration.setAllowedMethods(Arrays.asList("GET", "POST", "PUT", "DELETE"));
        configuration.setAllowedHeaders(Arrays.asList("Authorization", "Content-Type"));
        configuration.setAllowCredentials(true);

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", configuration);
        return source;
    }
}