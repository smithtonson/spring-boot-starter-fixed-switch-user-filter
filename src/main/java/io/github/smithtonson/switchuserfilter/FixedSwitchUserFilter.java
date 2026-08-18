package io.github.smithtonson.switchuserfilter;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.jspecify.annotations.Nullable;
import org.springframework.beans.BeansException;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.ApplicationEventPublisherAware;
import org.springframework.context.MessageSource;
import org.springframework.context.MessageSourceAware;
import org.springframework.context.support.MessageSourceAccessor;
import org.springframework.core.log.LogMessage;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AccountStatusUserDetailsChecker;
import org.springframework.security.authentication.AuthenticationCredentialsNotFoundException;
import org.springframework.security.authentication.AuthenticationDetailsSource;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.SpringSecurityMessageSource;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsChecker;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationSuccessHandler;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.security.web.authentication.switchuser.AuthenticationSwitchUserEvent;
import org.springframework.security.web.authentication.switchuser.SwitchUserAuthorityChanger;
import org.springframework.security.web.authentication.switchuser.SwitchUserGrantedAuthority;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.util.UrlUtils;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.util.Assert;
import org.springframework.web.filter.GenericFilterBean;

import static org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher.pathPattern;

/**
 * Switch User processing filter responsible for user context switching.
 *
 * <p>This filter is a maintained fork of Spring Security's {@code SwitchUserFilter},
 * rebased from Spring Security 7.1.0. The sole intended difference from upstream
 * is the use of {@link SwitchUserToken} in place of
 * {@code UsernamePasswordAuthenticationToken} when creating the switched-user
 * authentication token. This prevents standard header-based authentication filters
 * (e.g. {@code BasicAuthenticationFilter}, {@code BearerTokenAuthenticationFilter})
 * from recognising and overwriting the switched context on subsequent requests.
 *
 * <p>See <a href="https://github.com/spring-projects/spring-security/issues/9027">
 * spring-security#9027</a> for the issue discussion and why this is required
 * instead of adding a PR to the main project.
 *
 * <p>Additional security improvement over upstream: on exit, the original user is
 * reloaded from the {@link UserDetailsService} and re-validated via the
 * {@link UserDetailsChecker} before their authentication is restored. This prevents
 * a stale token from reinstating revoked authorities or re-enabling a disabled
 * account.
 *
 * @author Mark St.Godard (original upstream)
 * @author smithtonson
 * @see SwitchUserGrantedAuthority
 * @see SwitchUserToken
 */
public class FixedSwitchUserFilter extends GenericFilterBean
    implements ApplicationEventPublisherAware, MessageSourceAware {

    public static final String SPRING_SECURITY_SWITCH_USERNAME_KEY = "username";

    public static final String ROLE_PREVIOUS_ADMINISTRATOR = "ROLE_PREVIOUS_ADMINISTRATOR";

    private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder
        .getContextHolderStrategy();

    private @Nullable ApplicationEventPublisher eventPublisher;

    private AuthenticationDetailsSource<HttpServletRequest, ?> authenticationDetailsSource =
        new WebAuthenticationDetailsSource();

    protected MessageSourceAccessor messages = SpringSecurityMessageSource.getAccessor();

    private RequestMatcher exitUserMatcher = createMatcher("/logout/impersonate");

    private RequestMatcher switchUserMatcher = createMatcher("/login/impersonate");

    private @Nullable String targetUrl;

    private @Nullable String switchFailureUrl;

    private String usernameParameter = SPRING_SECURITY_SWITCH_USERNAME_KEY;

    private String switchAuthorityRole = ROLE_PREVIOUS_ADMINISTRATOR;

    private @Nullable SwitchUserAuthorityChanger switchUserAuthorityChanger;

    private UserDetailsService userDetailsService;

    private UserDetailsChecker userDetailsChecker = new AccountStatusUserDetailsChecker();

    private AuthenticationSuccessHandler successHandler;

    private AuthenticationFailureHandler failureHandler;

    private SecurityContextRepository securityContextRepository = new HttpSessionSecurityContextRepository();

    @Override
    public void afterPropertiesSet() {
        Assert.notNull(this.userDetailsService, "userDetailsService must be specified");
        Assert.isTrue(this.successHandler != null || this.targetUrl != null,
                      "You must set either a successHandler or the targetUrl");
        if (this.targetUrl != null) {
            Assert.isNull(this.successHandler, "You cannot set both successHandler and targetUrl");
            this.successHandler = new SimpleUrlAuthenticationSuccessHandler(this.targetUrl);
        }
        if (this.failureHandler == null) {
            this.failureHandler = (this.switchFailureUrl != null)
                ? new SimpleUrlAuthenticationFailureHandler(this.switchFailureUrl)
                : new SimpleUrlAuthenticationFailureHandler();
        }
        else {
            Assert.isNull(this.switchFailureUrl,
                          "You cannot set both a switchFailureUrl and a failureHandler");
        }
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
        throws IOException, ServletException {
        doFilter((HttpServletRequest) request, (HttpServletResponse) response, chain);
    }

    private void doFilter(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
        throws IOException, ServletException {
        if (requiresSwitchUser(request)) {
            try {
                Authentication targetUser = attemptSwitchUser(request);
                SecurityContext context = this.securityContextHolderStrategy.createEmptyContext();
                context.setAuthentication(targetUser);
                this.securityContextHolderStrategy.setContext(context);
                this.logger.debug(LogMessage.format("Set SecurityContextHolder to %s", targetUser));
                this.securityContextRepository.saveContext(context, request, response);
                this.successHandler.onAuthenticationSuccess(request, response, targetUser);
            }
            catch (AuthenticationException ex) {
                this.logger.debug("Failed to switch user", ex);
                this.failureHandler.onAuthenticationFailure(request, response, ex);
            }
            return;
        }
        if (requiresExitUser(request)) {
            Authentication originalUser = attemptExitUser(request);
            SecurityContext context = this.securityContextHolderStrategy.createEmptyContext();
            context.setAuthentication(originalUser);
            this.securityContextHolderStrategy.setContext(context);
            this.logger.debug(LogMessage.format("Set SecurityContextHolder to %s", originalUser));
            this.securityContextRepository.saveContext(context, request, response);
            this.successHandler.onAuthenticationSuccess(request, response, originalUser);
            return;
        }
        this.logger.trace(LogMessage.format(
            "Did not attempt to switch user since request did not match [%s] or [%s]",
            this.switchUserMatcher, this.exitUserMatcher));
        chain.doFilter(request, response);
    }

    /**
     * Attempt to switch to another user. If the user does not exist or is not active,
     * an {@link AuthenticationException} is thrown.
     *
     * @param request the HTTP servlet request
     * @return the new {@link Authentication} for the switched-to user
     * @throws AuthenticationException if the switch fails
     */
    protected Authentication attemptSwitchUser(HttpServletRequest request) throws AuthenticationException {
        String username = request.getParameter(this.usernameParameter);
        if (username == null) {
            username = "";
        }
        this.logger.debug(LogMessage.format("Attempting to switch to user [%s]", username));
        UserDetails targetUser = this.userDetailsService.loadUserByUsername(username);
        this.userDetailsChecker.check(targetUser);
        Authentication targetUserRequest = createSwitchUserToken(request, targetUser);
        this.logger.debug(LogMessage.format("Switch User Token [%s]", targetUserRequest));
        if (this.eventPublisher != null) {
            this.eventPublisher.publishEvent(new AuthenticationSwitchUserEvent(
                this.securityContextHolderStrategy.getContext().getAuthentication(), targetUser));
        }
        return targetUserRequest;
    }

    /**
     * Attempt to exit from an already switched user, restoring the original authentication.
     *
     * <p>Unlike the upstream {@code SwitchUserFilter}, this implementation reloads the
     * original user from the {@link UserDetailsService} and re-validates their account
     * status before restoring their authentication. This prevents a stale token snapshot
     * from reinstating revoked authorities or a disabled/locked account.
     *
     * @param request the HTTP servlet request
     * @return the original {@link Authentication} object
     * @throws AuthenticationCredentialsNotFoundException if no switched authentication exists
     */
    protected Authentication attemptExitUser(HttpServletRequest request)
        throws AuthenticationCredentialsNotFoundException {
        Authentication current = this.securityContextHolderStrategy.getContext().getAuthentication();
        if (current == null) {
            throw new AuthenticationCredentialsNotFoundException(this.messages.getMessage(
                "SwitchUserFilter.noCurrentUser", "No current user associated with this request"));
        }
        Authentication original = getSourceAuthentication(current);
        if (original == null) {
            this.logger.debug("Failed to find original user");
            throw new AuthenticationCredentialsNotFoundException(this.messages.getMessage(
                "SwitchUserFilter.noOriginalAuthentication", "Failed to find original user"));
        }

        // Reload and re-validate the original user to prevent stale token restoration.
        UserDetails originalUser = null;
        if (original.getPrincipal() instanceof UserDetails storedDetails) {
            UserDetails freshDetails = this.userDetailsService.loadUserByUsername(storedDetails.getUsername());
            this.userDetailsChecker.check(freshDetails);
            SwitchUserToken freshToken = new SwitchUserToken(
                freshDetails, freshDetails.getPassword(), freshDetails.getAuthorities());
            freshToken.setDetails(original.getDetails());
            original = freshToken;
            originalUser = freshDetails;
        }

        if (this.eventPublisher != null) {
            this.eventPublisher.publishEvent(new AuthenticationSwitchUserEvent(current, originalUser));
        }
        return original;
    }

    /**
     * Create a switch user token that embeds the current {@link Authentication} inside a
     * {@link SwitchUserGrantedAuthority} so that the switch can later be reversed.
     *
     * <p>This method uses {@link SwitchUserToken} instead of
     * {@code UsernamePasswordAuthenticationToken}. This is the core fix for
     * <a href="https://github.com/spring-projects/spring-security/issues/9027">
     * spring-security#9027</a>: standard header-based auth filters do not recognise this
     * token type and will not overwrite the switched context on subsequent requests.
     *
     * @param request    the HTTP servlet request
     * @param targetUser the target user
     * @return the switch user token
     */
    private SwitchUserToken createSwitchUserToken(HttpServletRequest request, UserDetails targetUser) {
        Authentication currentAuthentication = getCurrentAuthentication(request);
        Assert.notNull(currentAuthentication, "currentAuthentication cannot be null");
        GrantedAuthority switchAuthority = new SwitchUserGrantedAuthority(
            this.switchAuthorityRole, currentAuthentication);
        Collection<? extends GrantedAuthority> orig = targetUser.getAuthorities();
        if (this.switchUserAuthorityChanger != null) {
            orig = this.switchUserAuthorityChanger.modifyGrantedAuthorities(targetUser, currentAuthentication, orig);
        }
        List<GrantedAuthority> newAuths = new ArrayList<>(orig);
        newAuths.add(switchAuthority);
        // KEY DIVERGENCE FROM UPSTREAM: use SwitchUserToken, not UsernamePasswordAuthenticationToken.
        SwitchUserToken targetUserRequest = new SwitchUserToken(
            targetUser, targetUser.getPassword(), newAuths);
        targetUserRequest.setDetails(this.authenticationDetailsSource.buildDetails(request));
        return targetUserRequest;
    }

    private @Nullable Authentication getCurrentAuthentication(HttpServletRequest request) {
        try {
            // SEC-1763. Check first if we are already switched.
            return attemptExitUser(request);
        }
        catch (AuthenticationCredentialsNotFoundException ex) {
            return this.securityContextHolderStrategy.getContext().getAuthentication();
        }
    }

    private @Nullable Authentication getSourceAuthentication(Authentication current) {
        Authentication original = null;
        Collection<? extends GrantedAuthority> authorities = current.getAuthorities();
        for (GrantedAuthority auth : authorities) {
            if (auth instanceof SwitchUserGrantedAuthority) {
                original = ((SwitchUserGrantedAuthority) auth).getSource();
                this.logger.debug(LogMessage.format("Found original switch user granted authority [%s]", original));
            }
        }
        return original;
    }

    protected boolean requiresExitUser(HttpServletRequest request) {
        return this.exitUserMatcher.matches(request);
    }

    protected boolean requiresSwitchUser(HttpServletRequest request) {
        return this.switchUserMatcher.matches(request);
    }

    @Override
    public void setApplicationEventPublisher(ApplicationEventPublisher eventPublisher) throws BeansException {
        this.eventPublisher = eventPublisher;
    }

    public void setAuthenticationDetailsSource(
            AuthenticationDetailsSource<HttpServletRequest, ?> authenticationDetailsSource) {
        Assert.notNull(authenticationDetailsSource, "AuthenticationDetailsSource required");
        this.authenticationDetailsSource = authenticationDetailsSource;
    }

    @Override
    public void setMessageSource(MessageSource messageSource) {
        Assert.notNull(messageSource, "messageSource cannot be null");
        this.messages = new MessageSourceAccessor(messageSource);
    }

    public void setUserDetailsService(UserDetailsService userDetailsService) {
        this.userDetailsService = userDetailsService;
    }

    public void setExitUserUrl(String exitUserUrl) {
        Assert.isTrue(UrlUtils.isValidRedirectUrl(exitUserUrl),
                      "exitUserUrl cannot be empty and must be a valid redirect URL");
        this.exitUserMatcher = createMatcher(exitUserUrl);
    }

    public void setExitUserMatcher(RequestMatcher exitUserMatcher) {
        Assert.notNull(exitUserMatcher, "exitUserMatcher cannot be null");
        this.exitUserMatcher = exitUserMatcher;
    }

    public void setSwitchUserUrl(String switchUserUrl) {
        Assert.isTrue(UrlUtils.isValidRedirectUrl(switchUserUrl),
                      "switchUserUrl cannot be empty and must be a valid redirect URL");
        this.switchUserMatcher = createMatcher(switchUserUrl);
    }

    public void setSwitchUserMatcher(RequestMatcher switchUserMatcher) {
        Assert.notNull(switchUserMatcher, "switchUserMatcher cannot be null");
        this.switchUserMatcher = switchUserMatcher;
    }

    public void setTargetUrl(String targetUrl) {
        this.targetUrl = targetUrl;
    }

    public void setSuccessHandler(AuthenticationSuccessHandler successHandler) {
        Assert.notNull(successHandler, "successHandler cannot be null");
        this.successHandler = successHandler;
    }

    public void setSwitchFailureUrl(String switchFailureUrl) {
        Assert.isTrue(UrlUtils.isValidRedirectUrl(switchFailureUrl),
                      "switchFailureUrl must be a valid redirect URL");
        this.switchFailureUrl = switchFailureUrl;
    }

    public void setFailureHandler(AuthenticationFailureHandler failureHandler) {
        Assert.notNull(failureHandler, "failureHandler cannot be null");
        this.failureHandler = failureHandler;
    }

    public void setSwitchUserAuthorityChanger(SwitchUserAuthorityChanger switchUserAuthorityChanger) {
        this.switchUserAuthorityChanger = switchUserAuthorityChanger;
    }

    public void setUserDetailsChecker(UserDetailsChecker userDetailsChecker) {
        this.userDetailsChecker = userDetailsChecker;
    }

    public void setUsernameParameter(String usernameParameter) {
        this.usernameParameter = usernameParameter;
    }

    public void setSwitchAuthorityRole(String switchAuthorityRole) {
        Assert.notNull(switchAuthorityRole, "switchAuthorityRole cannot be null");
        this.switchAuthorityRole = switchAuthorityRole;
    }

    /**
     * Sets the {@link SecurityContextHolderStrategy} to use. The default action is to use
     * the {@link SecurityContextHolderStrategy} stored in {@link SecurityContextHolder}.
     *
     * @since Spring Security 5.8
     */
    public void setSecurityContextHolderStrategy(SecurityContextHolderStrategy securityContextHolderStrategy) {
        Assert.notNull(securityContextHolderStrategy, "securityContextHolderStrategy cannot be null");
        this.securityContextHolderStrategy = securityContextHolderStrategy;
    }

    /**
     * Sets the {@link SecurityContextRepository} used to save the {@link SecurityContext}
     * after a successful switch or exit. The default is
     * {@link HttpSessionSecurityContextRepository}.
     *
     * @param securityContextRepository the repository to use; cannot be null
     * @since Spring Security 5.7.7
     */
    public void setSecurityContextRepository(SecurityContextRepository securityContextRepository) {
        Assert.notNull(securityContextRepository, "securityContextRepository cannot be null");
        this.securityContextRepository = securityContextRepository;
    }

    private static RequestMatcher createMatcher(String pattern) {
        return pathPattern(HttpMethod.POST, pattern);
    }
}
