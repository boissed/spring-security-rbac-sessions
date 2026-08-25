package home.securityrbacsession.security.evaluator;

import org.jooq.DSLContext;
import org.springframework.security.access.PermissionEvaluator;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;

import java.io.Serializable;

import static org.jooq.impl.DSL.*;

public class CustomPermissionEvaluator implements PermissionEvaluator {

    private final DSLContext dsl;

    public CustomPermissionEvaluator(DSLContext dsl) {
        this.dsl = dsl;
    }

    @Override
    public boolean hasPermission(Authentication authentication, Object targetDomainObject, Object permission) {
        if (authentication == null || !authentication.isAuthenticated()) {
            return false;
        }
        return hasGlobalPermission(extractUsername(authentication), permission.toString());
    }

    @Override
    public boolean hasPermission(Authentication authentication, Serializable targetId, String targetType, Object permission) {
        if (authentication == null || !authentication.isAuthenticated()) {
            return false;
        }

        String username = extractUsername(authentication);
        String permissionName = buildPermissionName(targetType, permission.toString());
        
        return hasPermissionForResource(username, permissionName, targetType, targetId);
    }

    private String extractUsername(Authentication authentication) {
        Object principal = authentication.getPrincipal();
        if (principal instanceof UserDetails) {
            return ((UserDetails) principal).getUsername();
        }
        return principal.toString();
    }

    private String buildPermissionName(String resourceType, String action) {
        return resourceType.toUpperCase() + "_" + action.toUpperCase();
    }

    private boolean hasPermissionForResource(String username, String permissionName, String resourceType, Serializable targetId) {
        try {
            // Check role-based permissions (roles have ROLE_ prefix in database)
            Integer count = dsl.selectCount()
                .from(table("users").as("u"))
                .join(table("user_roles").as("ur")).on(field("u.id").eq(field("ur.user_id")))
                .join(table("role_permissions").as("rp")).on(field("ur.role_id").eq(field("rp.role_id")))
                .join(table("permissions").as("p")).on(field("rp.permission_id").eq(field("p.id")))
                .where(field("u.username").eq(username))
                .and(field("p.name").eq(permissionName))
                .fetchOne(0, Integer.class);

            if (count != null && count > 0) {
                return true;
            }

            // Check user-specific permission overrides
            Integer userPermCount = dsl.selectCount()
                .from(table("users").as("u"))
                .join(table("user_permissions").as("up")).on(field("u.id").eq(field("up.user_id")))
                .join(table("permissions").as("p")).on(field("up.permission_id").eq(field("p.id")))
                .where(field("u.username").eq(username))
                .and(field("p.name").eq(permissionName))
                .and(field("up.granted").eq(true))
                .fetchOne(0, Integer.class);

            return userPermCount != null && userPermCount > 0;

        } catch (Exception e) {
            return false;
        }
    }

    private boolean hasGlobalPermission(String username, String permission) {
        return hasPermissionForResource(username, permission, "", null);
    }
}