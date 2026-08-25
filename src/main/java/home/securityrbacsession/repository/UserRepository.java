package home.securityrbacsession.repository;

import static home.generated.jooq.tables.Users.USERS;
import static home.generated.jooq.tables.Roles.ROLES;
import static home.generated.jooq.tables.UserRoles.USER_ROLES;

import home.generated.jooq.tables.records.UsersRecord;
import org.jooq.DSLContext;
import org.springframework.stereotype.Repository;

import java.util.Collections;
import java.util.List;

@Repository
public class UserRepository {
    private final DSLContext dslContext;  // JOOQ for database operations
    
    public UserRepository(DSLContext dslContext) {
        this.dslContext = dslContext;
    }
    
    public UsersRecord findByEmail(String email) {
        return dslContext.selectFrom(USERS)
            .where(USERS.EMAIL.eq(email))
            .fetchOne();
    }

    public List<String> findRolesByUserId(Integer userId) {
        if (userId == null) {
            return Collections.emptyList(); // or throw IllegalArgumentException
        }
        return dslContext.select(ROLES.NAME)
                .from(ROLES)
                .join(USER_ROLES).on(ROLES.ID.eq(USER_ROLES.ROLE_ID))
                .where(USER_ROLES.USER_ID.eq(userId))
                .fetchInto(String.class);
    }

        public UsersRecord save(UsersRecord user) {
            if (user.getId() == null) {
                // Insert new user
                return dslContext.insertInto(USERS)
                        .set(USERS.EMAIL, user.getEmail())
                        .set(USERS.USERNAME, user.getUsername())
                        .set(USERS.PASSWORD, user.getPassword())
                        .set(USERS.ACTIVE, user.getActive())
                        .returning()
                        .fetchOne();
            } else {
                // Update existing user
                dslContext.update(USERS)
                        .set(USERS.EMAIL, user.getEmail())
                        .set(USERS.USERNAME, user.getUsername())
                        .set(USERS.ACTIVE, user.getActive())
                        .where(USERS.ID.eq(user.getId()))
                        .execute();
                return user;
            }
        }
}