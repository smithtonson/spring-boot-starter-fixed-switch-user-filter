# Fixed SwitchUserFilter Spring Boot Starter

A Spring Boot starter that provides a corrected implementation of
Spring Security's `SwitchUserFilter`, fixing user-switching in browser contexts
where the `Authorization` header would otherwise override and reset the
impersonation.

**Fixes:** [spring-projects/spring-security#9027](https://github.com/spring-projects/spring-security/issues/9027)

---

Spring Security's built-in `SwitchUserFilter` lets privileged users 
(e.g. `ROLE_ADMIN`) impersonate other users - similar to Unix's `su`.
However, in browser-based applications that use header-based authentication 
(Basic Auth or Bearer tokens), every subsequent request carries the original 
`Authorization` header by design. Standard security filters process that header
and reset the `SecurityContext` back to the original user, **undoing the switch on every request**.

## Overriding the Standard SwitchUserFilter

This library solves the problem with two components:

1. **`SwitchUserToken`** A custom `AbstractAuthenticationToken` (not a 
`UsernamePasswordAuthenticationToken` which the standard SwitchUserFilter uses).
Because `BasicAuthenticationFilter`, `BearerTokenAuthenticationFilter`, and 
similar filters only replace token types they recognize, this custom token is 
left untouched and thus the switch persists across requests.

2. **`FixedSwitchUserFilter`** A drop-in replacement for Spring Security's
`SwitchUserFilter` that uses `SwitchUserToken` internally. It stores the
original admin's `Authentication` object inside a `SwitchUserGrantedAuthority`
on the switched token, enabling a clean exit back to the original user at any 
time.

---

## Requirements

- Java 17+
- Spring Boot 4.x
- Spring Security (web)

---

## Auto-Configuration

This library is a Spring Boot starter. When it is on the classpath, it automatically:

1. **Registers a `FixedSwitchUserFilter` bean** configured from `spring.security.switch-user.*` properties - as long as a `UserDetailsService` bean is present and no `FixedSwitchUserFilter` or `SwitchUserFilter` bean is already defined.

2. **Registers a `SecurityFilterChain` bean** named `switchUserSecurityFilterChain` (order 1) that:
   - Matches only the switch and exit URLs
   - Requires `ROLE_ADMIN` (configurable) for the switch URL
   - Requires authentication for the exit URL
   - Adds `FixedSwitchUserFilter` after Spring Security's `AuthorizationFilter`

   This is active only when `spring-security-config` is on the classpath (i.e., your app uses `spring-boot-starter-security`).

### Override behaviour

| You want to...                                            | Do this |
|-----------------------------------------------------------|---------|
| Disable everything                                        | `spring.security.switch-user.enabled=false` |
| Keep the filter but configure the security chain yourself | Declare your own `@Bean("switchUserSecurityFilterChain")` |
| Fully customise the filter                                | Declare your own `FixedSwitchUserFilter` bean |
| Keep using Spring's `SwitchUserFilter`                    | Declare a `SwitchUserFilter` bean |

---

## Installation

Add the dependency to your `pom.xml`:

```xml
<dependency>
    <groupId>io.github.smithtonson</groupId>
    <artifactId>fixedswitchuserfilter-spring-boot-starter</artifactId>
    <version>1.0.0</version>
</dependency>
```

---

## Usage

### Zero-configuration

With the starter on the classpath and a `UserDetailsService` bean in your context, everything is auto-configured. The `FixedSwitchUserFilter` bean and its `SecurityFilterChain` are created automatically from the properties below.

### Manual configuration

If you need full control, declare a `FixedSwitchUserFilter` bean yourself (which suppresses auto-configuration) and add it to your own `SecurityFilterChain`:

```java
@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Bean
    public FixedSwitchUserFilter switchUserFilter(UserDetailsService userDetailsService) {
        return new FixedSwitchUserFilter()
            .setUserDetailsService(userDetailsService);
            .setTargetUrl("/");
            .setSwitchFailureUrl("/switch-error");  // optional
    }

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http,
                                           FixedSwitchUserFilter switchUserFilter) throws Exception {
        http
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/login/impersonate").hasRole("ADMIN")
                .requestMatchers("/logout/impersonate").authenticated()
                .anyRequest().authenticated()
            )
            .addFilterAfter(switchUserFilter, AuthorizationFilter.class);

        return http.build();
    }
}
```

### Switching to a user

```
POST /login/impersonate?username=<target-username>
```

The authenticated admin sends a POST to the switch URL. On success, the security context is updated to the target user's identity and a redirect is issued.

### Exiting the switch

```
GET /logout/impersonate
```

The currently switched user hits the exit URL to revert back to the original admin identity.

---

## Configuration

### Application properties (`spring.security.switch-user.*`)

All properties can be set in `application.properties` or `application.yml`:

| Property                                              | Default                       | Description |
|-------------------------------------------------------|-------------------------------|-------------|
| `spring.security.switch-user.enabled`                 | `true`                        | Set to `false` to disable all auto-configuration |
| `spring.security.switch-user.switch-url`              | `/login/impersonate`          | URL that triggers a user switch |
| `spring.security.switch-user.exit-url`                | `/logout/impersonate`         | URL that exits the current switch |
| `spring.security.switch-user.target-url`              | `/`                           | Redirect after a successful switch or exit |
| `spring.security.switch-user.failure-url`             | *(write error to response)*   | Redirect when a switch fails |
| `spring.security.switch-user.username-parameter`      | `username`                    | Request parameter containing the target username |
| `spring.security.switch-user.switch-authority-role`   | `ROLE_PREVIOUS_ADMINISTRATOR` | Authority role embedded in the switched token to enable exit |
| `spring.security.switch-user.required-role`           | `ROLE_ADMIN`                  | Role required to access the switch URL (auto-configured chain only) |

### Filter bean setters

When using manual configuration, all of these setters are available on `FixedSwitchUserFilter`:

| Setter                                                        | Default                                       | Description |
|---------------------------------------------------------------|-----------------------------------------------|-------------|
| `setUserDetailsService(UserDetailsService)`                   | *(required)*                                  | Service to load target user details |
| `setTargetUrl(String)`                                        | *(required unless `setSuccessHandler` used)*  | Redirect URL after successful switch or exit |
| `setSuccessHandler(AuthenticationSuccessHandler)`             |                                               | Custom handler for switch/exit success; mutually exclusive with `targetUrl` |
| `setSwitchFailureUrl(String)`                                 | *(write error to response)*                   | Redirect URL when switch fails |
| `setFailureHandler(AuthenticationFailureHandler)`             |                                               | Custom handler for switch failure; mutually exclusive with `switchFailureUrl` |
| `setSwitchUserUrl(String)`                                    | `/login/impersonate`                          | URL that triggers a user switch |
| `setSwitchUserMatcher(RequestMatcher)`                        |                                               | Custom matcher for the switch URL |
| `setExitUserUrl(String)`                                      | `/logout/impersonate`                         | URL that triggers exit from impersonation |
| `setExitUserMatcher(RequestMatcher)`                          |                                               | Custom matcher for the exit URL |
| `setUsernameParameter(String)`                                | `username`                                    | Request parameter name containing the target username |
| `setSwitchAuthorityRole(String)`                              | `ROLE_PREVIOUS_ADMINISTRATOR`                 | Authority role name embedded in the token to track the original user |
| `setSwitchUserAuthorityChanger(SwitchUserAuthorityChanger)`   |                                               | Hook to customise the authorities granted to the switched user |
| `setUserDetailsChecker(UserDetailsChecker)`                   | `AccountStatusUserDetailsChecker`             | Validates the target account is active, non-locked, etc. |
| `setAuthenticationDetailsSource(AuthenticationDetailsSource)` | `WebAuthenticationDetailsSource`              | Builds authentication details from the request |
| `setSecurityContextHolderStrategy(SecurityContextHolderStrategy)` | `SecurityContextHolder.getContextHolderStrategy()` | Strategy used to get/set the `SecurityContext` |
| `setSecurityContextRepository(SecurityContextRepository)`     | `HttpSessionSecurityContextRepository`        | Repository used to persist the `SecurityContext` after a switch or exit |

## Security

### HTTP method restriction

Both the switch URL and the exit URL only respond to **`POST` requests**. `GET` (and all other methods) are rejected at the filter level. This prevents CSRF attacks via simple `<img>` or `<a href>` links that could otherwise trick an authenticated admin into involuntarily switching identity.

When using the auto-configured `SecurityFilterChain`, `GET` requests to these URLs are blocked with `403 Forbidden` before the filter is reached (defence-in-depth).

Ensure your application's CSRF protection is enabled (the Spring Security default) so that `POST` requests to these URLs also require a valid CSRF token.

### Account re-validation on exit

When an admin exits an impersonation session, the original user is **reloaded from the `UserDetailsService`** and their account status is **re-checked** before the authentication is restored. This prevents a stale snapshot from reinstating revoked roles or re-enabling a disabled/locked account that was valid at switch time but has since been modified.

## License

Licensed under the [Apache License 2.0](https://spdx.org/licenses/Apache-2.0.html).
