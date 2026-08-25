package home.securityrbacsession.service;

import home.generated.jooq.tables.records.UsersRecord;
import home.securityrbacsession.repository.UserRepository;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.UUID;

@Service
public class UserService {
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder; // Add this

    public UserService(UserRepository userRepository, PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder; // Add this
    }

    public UsersRecord findByEmail(String email) {
        return userRepository.findByEmail(email);
    }

    public List<String> findRolesByUserId(Integer userId) {
        return userRepository.findRolesByUserId(userId);
    }

    public UsersRecord save(UsersRecord user) {
        return userRepository.save(user);
    }

    @Transactional
    public UsersRecord findOrCreateUser(String email, OAuth2User oAuth2User) {

        UsersRecord existingUser = findByEmail(email);

        if (existingUser != null) {
            return existingUser;
        }

        UsersRecord newUser = new UsersRecord();
        newUser.setEmail(email);
        newUser.setUsername(oAuth2User.getAttribute("name"));
        newUser.setPassword(passwordEncoder.encode(UUID.randomUUID().toString()));
        newUser.setActive((byte) 1);

        return save(newUser);
    }

}
