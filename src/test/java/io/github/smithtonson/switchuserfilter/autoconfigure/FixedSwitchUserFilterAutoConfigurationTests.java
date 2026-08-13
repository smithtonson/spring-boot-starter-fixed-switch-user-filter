package io.github.smithtonson.switchuserfilter.autoconfigure;

import io.github.smithtonson.switchuserfilter.FixedSwitchUserFilter;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.authentication.switchuser.SwitchUserFilter;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link FixedSwitchUserFilterAutoConfiguration}.
 */
class FixedSwitchUserFilterAutoConfigurationTests {

    private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
        .withConfiguration(AutoConfigurations.of(FixedSwitchUserFilterAutoConfiguration.class));

    @Test
    void filterBeanIsCreatedWhenUserDetailsServiceIsPresent() {
        contextRunner
            .withUserConfiguration(SecurityAndUserDetailsConfiguration.class)
            .run(context -> assertThat(context).hasSingleBean(FixedSwitchUserFilter.class));
    }

    @Test
    void filterBeanIsNotCreatedWhenUserDetailsServiceIsMissing() {
        contextRunner
            .run(context -> assertThat(context).doesNotHaveBean(FixedSwitchUserFilter.class));
    }

    @Test
    void filterBeanIsNotCreatedWhenDisabled() {
        contextRunner
            .withUserConfiguration(SecurityAndUserDetailsConfiguration.class)
            .withPropertyValues("spring.security.switch-user.enabled=false")
            .run(context -> assertThat(context).doesNotHaveBean(FixedSwitchUserFilter.class));
    }

    @Test
    void customFixedSwitchUserFilterBeanIsNotOverridden() {
        contextRunner
            .withUserConfiguration(SecurityAndUserDetailsConfiguration.class, CustomFilterConfiguration.class)
            .run(context -> {
                assertThat(context).hasSingleBean(FixedSwitchUserFilter.class);
                assertThat(context.getBean(FixedSwitchUserFilter.class))
                    .isSameAs(context.getBean("customFilter"));
            });
    }

    @Test
    void filterBeanIsNotCreatedWhenSwitchUserFilterAlreadyPresent() {
        contextRunner
            .withUserConfiguration(UserDetailsOnlyConfiguration.class, LegacySwitchUserFilterConfiguration.class)
            .run(context -> assertThat(context).doesNotHaveBean(FixedSwitchUserFilter.class));
    }

    @Test
    void defaultPropertiesAreApplied() {
        contextRunner
            .withUserConfiguration(SecurityAndUserDetailsConfiguration.class)
            .run(context -> {
                FixedSwitchUserFilterProperties props =
                    context.getBean(FixedSwitchUserFilterProperties.class);
                assertThat(props.getSwitchUrl()).isEqualTo("/login/impersonate");
                assertThat(props.getExitUrl()).isEqualTo("/logout/impersonate");
                assertThat(props.getTargetUrl()).isEqualTo("/");
                assertThat(props.getUsernameParameter()).isEqualTo("username");
                assertThat(props.getSwitchAuthorityRole()).isEqualTo("ROLE_PREVIOUS_ADMINISTRATOR");
                assertThat(props.getRequiredRole()).isEqualTo("ROLE_ADMIN");
                assertThat(props.getFailureUrl()).isNull();
            });
    }

    @Test
    void customPropertiesAreRespected() {
        contextRunner
            .withUserConfiguration(SecurityAndUserDetailsConfiguration.class)
            .withPropertyValues(
                "spring.security.switch-user.switch-url=/admin/switch",
                "spring.security.switch-user.exit-url=/admin/exit",
                "spring.security.switch-user.target-url=/dashboard",
                "spring.security.switch-user.failure-url=/switch-error",
                "spring.security.switch-user.username-parameter=targetUser",
                "spring.security.switch-user.switch-authority-role=ROLE_ORIG_ADMIN",
                "spring.security.switch-user.required-role=ROLE_SUPERUSER"
            )
            .run(context -> {
                FixedSwitchUserFilterProperties props =
                    context.getBean(FixedSwitchUserFilterProperties.class);
                assertThat(props.getSwitchUrl()).isEqualTo("/admin/switch");
                assertThat(props.getExitUrl()).isEqualTo("/admin/exit");
                assertThat(props.getTargetUrl()).isEqualTo("/dashboard");
                assertThat(props.getFailureUrl()).isEqualTo("/switch-error");
                assertThat(props.getUsernameParameter()).isEqualTo("targetUser");
                assertThat(props.getSwitchAuthorityRole()).isEqualTo("ROLE_ORIG_ADMIN");
                assertThat(props.getRequiredRole()).isEqualTo("ROLE_SUPERUSER");
            });
    }

    // Configurations used in tests

    /** Full setup: @EnableWebSecurity + UserDetailsService — enables the SecurityFilterChain configuration. */
    @Configuration
    @EnableWebSecurity
    static class SecurityAndUserDetailsConfiguration {
        @Bean
        UserDetailsService userDetailsService() {
            return new InMemoryUserDetailsManager(
                User.withUsername("admin").password("{noop}password").roles("ADMIN").build()
            );
        }
    }

    /** UserDetailsService only, without @EnableWebSecurity — prevents the SecurityFilterChain from activating. */
    @Configuration
    static class UserDetailsOnlyConfiguration {
        @Bean
        UserDetailsService userDetailsService() {
            return new InMemoryUserDetailsManager(
                User.withUsername("admin").password("{noop}password").roles("ADMIN").build()
            );
        }
    }

    @Configuration
    static class CustomFilterConfiguration {
        @Bean("customFilter")
        FixedSwitchUserFilter customFilter(UserDetailsService uds) {
            FixedSwitchUserFilter filter = new FixedSwitchUserFilter();
            filter.setUserDetailsService(uds);
            filter.setTargetUrl("/custom");
            return filter;
        }
    }

    @Configuration
    static class LegacySwitchUserFilterConfiguration {
        @Bean
        SwitchUserFilter switchUserFilter(UserDetailsService uds) {
            SwitchUserFilter filter = new SwitchUserFilter();
            filter.setUserDetailsService(uds);
            filter.setTargetUrl("/");
            return filter;
        }
    }
}

