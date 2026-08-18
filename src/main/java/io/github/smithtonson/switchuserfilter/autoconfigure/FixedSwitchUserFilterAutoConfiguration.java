package io.github.smithtonson.switchuserfilter.autoconfigure;

import org.springframework.http.HttpMethod;
import io.github.smithtonson.switchuserfilter.FixedSwitchUserFilter;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication.Type;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.authentication.switchuser.SwitchUserFilter;

/**
 * {@link AutoConfiguration Auto-configuration} for {@link FixedSwitchUserFilter}.
 *
 * <p>When a {@link UserDetailsService} bean is present and no {@link FixedSwitchUserFilter}
 * or {@link SwitchUserFilter} bean has been registered, this configuration:
 * <ol>
 *   <li>Creates a {@link FixedSwitchUserFilter} bean configured from
 *       {@link FixedSwitchUserFilterProperties} ({@code spring.security.switch-user.*}).</li>
 *   <li>Creates a {@link SecurityFilterChain} that secures the switch and exit URLs and
 *       adds the filter after Spring Security's {@link AuthorizationFilter}.</li>
 * </ol>
 *
 * <p>Any of these beans can be overridden by declaring your own bean of the same type.
 * Auto-configuration can be disabled entirely with:
 * <pre>{@code spring.security.switch-user.enabled=false}</pre>
 */
@AutoConfiguration
@ConditionalOnWebApplication(type = Type.SERVLET)
@ConditionalOnClass({FixedSwitchUserFilter.class, UserDetailsService.class})
@ConditionalOnProperty(
    prefix = "spring.security.switch-user",
    name = "enabled",
    havingValue = "true",
    matchIfMissing = true
)
@EnableConfigurationProperties(FixedSwitchUserFilterProperties.class)
public class FixedSwitchUserFilterAutoConfiguration {

    /**
     * Creates the {@link FixedSwitchUserFilter} bean, wired with the provided
     * {@link UserDetailsService} and all settings from {@link FixedSwitchUserFilterProperties}.
     *
     * <p>This bean is skipped if any {@link FixedSwitchUserFilter} or
     * {@link SwitchUserFilter} bean is already present in the context, allowing
     * full manual control when needed
     */
    @Bean
    @ConditionalOnMissingBean({FixedSwitchUserFilter.class, SwitchUserFilter.class})
    @ConditionalOnBean(UserDetailsService.class)
    public FixedSwitchUserFilter fixedSwitchUserFilter(
            UserDetailsService userDetailsService,
            FixedSwitchUserFilterProperties properties) {

        FixedSwitchUserFilter filter = new FixedSwitchUserFilter();
        filter.setUserDetailsService(userDetailsService);
        filter.setSwitchUserUrl(properties.getSwitchUrl());
        filter.setExitUserUrl(properties.getExitUrl());
        filter.setUsernameParameter(properties.getUsernameParameter());
        filter.setSwitchAuthorityRole(properties.getSwitchAuthorityRole());
        filter.setTargetUrl(properties.getTargetUrl());

        if (properties.getFailureUrl() != null) {
            filter.setSwitchFailureUrl(properties.getFailureUrl());
        }

        return filter;
    }

    /**
     * Inner configuration that registers a {@link SecurityFilterChain} for the switch-user
     * endpoints. Activated only when {@code spring-security-config} (and therefore
     * {@link HttpSecurity}) is on the classpath. i.e. when the consuming application
     * has {@code spring-boot-starter-security} or equivalent on its classpath.
     *
     * <p>The filter chain:
     * <ul>
     *   <li>Matches only the switch URL and exit URL, leaving all other URLs to the
     *       application's own security configuration.</li>
     *   <li>Requires the configured {@code requiredRole} (default {@code ROLE_ADMIN})
     *       for the switch URL.</li>
     *   <li>Requires authentication for the exit URL.</li>
     *   <li>Adds the {@link FixedSwitchUserFilter} after {@link AuthorizationFilter} so
     *       that Spring Security's authorization decisions are applied first.</li>
     * </ul>
     *
     * <p>Override the {@code switchUserSecurityFilterChain} bean to customize security
     * constraints or filter ordering for these URLs.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(HttpSecurity.class)
    @ConditionalOnBean(FixedSwitchUserFilter.class)
    static class SwitchUserSecurityFilterChainConfiguration {

        @Bean("switchUserSecurityFilterChain")
        @ConditionalOnMissingBean(name = "switchUserSecurityFilterChain")
        @Order(1)
        SecurityFilterChain switchUserSecurityFilterChain(
                HttpSecurity http,
                FixedSwitchUserFilter switchUserFilter,
                FixedSwitchUserFilterProperties properties) throws Exception {

            http
                .securityMatcher(properties.getSwitchUrl(), properties.getExitUrl())
                .authorizeHttpRequests(auth -> auth
                    .requestMatchers(HttpMethod.POST, properties.getSwitchUrl())
                        .hasRole(stripRolePrefix(properties.getRequiredRole()))
                    .requestMatchers(HttpMethod.POST, properties.getExitUrl())
                        .authenticated()
                    .anyRequest().denyAll()
                )
                .addFilterAfter(switchUserFilter, AuthorizationFilter.class);

            return http.build();
        }

        private static String stripRolePrefix(String role) {
            return role.startsWith("ROLE_") ? role.substring(5) : role;
        }
    }
}
