package io.github.smithtonson.switchuserfilter.autoconfigure;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Configuration properties for {@link io.github.smithtonson.switchuserfilter.FixedSwitchUserFilter}.
 * All properties are bound under the prefix {@code spring.security.switch-user}.
 */
@ConfigurationProperties(prefix = "spring.security.switch-user")
public class FixedSwitchUserFilterProperties {

    /**
     * Whether to enable the FixedSwitchUserFilter auto-configuration.
     */
    private boolean enabled = true;

    /**
     * URL that triggers a user switch (impersonation).
     * Must be secured so that only privileged users (e.g. ROLE_ADMIN) can access it.
     */
    private String switchUrl = "/login/impersonate";

    /**
     * URL that exits the current user switch and restores the original user.
     */
    private String exitUrl = "/logout/impersonate";

    /**
     * URL to redirect to after a successful switch or exit.
     * Mutually exclusive with a custom successHandler bean.
     */
    private String targetUrl = "/";

    /**
     * URL to redirect to when a switch fails (e.g. user not found, account locked).
     * If not set, an error is written directly to the response.
     * Mutually exclusive with a custom failureHandler bean.
     */
    private String failureUrl;

    /**
     * Name of the request parameter that contains the username to switch to.
     */
    private String usernameParameter = "username";

    /**
     * Name of the granted authority role used to track the original (pre-switch) user.
     * This authority is embedded in the switched user's token so the switch can be reversed.
     */
    private String switchAuthorityRole = "ROLE_PREVIOUS_ADMINISTRATOR";

    /**
     * Role required to access the switch URL.
     * The {@code ROLE_} prefix is optional — it will be stripped automatically when applying
     * {@code hasRole()} semantics in the auto-configured {@code SecurityFilterChain}.
     */
    private String requiredRole = "ROLE_ADMIN";

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public String getSwitchUrl() {
        return switchUrl;
    }

    public void setSwitchUrl(String switchUrl) {
        this.switchUrl = switchUrl;
    }

    public String getExitUrl() {
        return exitUrl;
    }

    public void setExitUrl(String exitUrl) {
        this.exitUrl = exitUrl;
    }

    public String getTargetUrl() {
        return targetUrl;
    }

    public void setTargetUrl(String targetUrl) {
        this.targetUrl = targetUrl;
    }

    public String getFailureUrl() {
        return failureUrl;
    }

    public void setFailureUrl(String failureUrl) {
        this.failureUrl = failureUrl;
    }

    public String getUsernameParameter() {
        return usernameParameter;
    }

    public void setUsernameParameter(String usernameParameter) {
        this.usernameParameter = usernameParameter;
    }

    public String getSwitchAuthorityRole() {
        return switchAuthorityRole;
    }

    public void setSwitchAuthorityRole(String switchAuthorityRole) {
        this.switchAuthorityRole = switchAuthorityRole;
    }

    public String getRequiredRole() {
        return requiredRole;
    }

    public void setRequiredRole(String requiredRole) {
        this.requiredRole = requiredRole;
    }
}
