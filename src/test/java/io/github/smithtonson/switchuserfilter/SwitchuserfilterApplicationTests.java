package io.github.smithtonson.switchuserfilter;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SwitchUserTokenTests {

    @Test
    void unauthenticatedTokenIsNotAuthenticated() {
        SwitchUserToken token = new SwitchUserToken("user", "password");
        assertThat(token.isAuthenticated()).isFalse();
        assertThat(token.getPrincipal()).isEqualTo("user");
        assertThat(token.getCredentials()).isEqualTo("password");
    }

    @Test
    void authenticatedTokenIsAuthenticated() {
        SwitchUserToken token = new SwitchUserToken("user", "password", List.of());
        assertThat(token.isAuthenticated()).isTrue();
    }

    @Test
    void setAuthenticatedTrueThrows() {
        SwitchUserToken token = new SwitchUserToken("user", "password");
        assertThatThrownBy(() -> token.setAuthenticated(true))
            .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void eraseCredentialsClearsPassword() {
        SwitchUserToken token = new SwitchUserToken("user", "password", List.of());
        token.eraseCredentials();
        assertThat(token.getCredentials()).isNull();
    }
}

