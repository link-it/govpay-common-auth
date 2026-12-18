package it.govpay.common.auth;

import static org.assertj.core.api.Assertions.assertThat;

import jakarta.servlet.http.Cookie;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockServletContext;

class SessionCookieClearingLogoutHandlerTest {

    private final SessionCookieClearingLogoutHandler handler = new SessionCookieClearingLogoutHandler();

    @Test
    void senzaConfigurazioneRimuoveJsessionidConPathRadice() {
        MockHttpServletRequest request = new MockHttpServletRequest(new MockServletContext());
        request.setContextPath("");

        Cookie cookie = esegui(request);

        assertThat(cookie.getName()).isEqualTo("JSESSIONID");
        assertThat(cookie.getPath()).isEqualTo("/");
        assertThat(cookie.getDomain()).isNull();
        assertThat(cookie.getMaxAge()).isZero();
        assertThat(cookie.isHttpOnly()).isTrue();
    }

    @Test
    void senzaPathConfiguratoUsaIlContextPathSenzaBarraFinale() {
        MockHttpServletRequest request = new MockHttpServletRequest(new MockServletContext());
        request.setContextPath("/govpay-console-api");

        assertThat(esegui(request).getPath()).isEqualTo("/govpay-console-api");
    }

    @Test
    void usaNomePathEDominioDelSessionCookieConfig() {
        MockServletContext context = new MockServletContext();
        context.getSessionCookieConfig().setName("GOVPAY_CONSOLE_SESSIONID");
        context.getSessionCookieConfig().setPath("/govpay-console-api");
        context.getSessionCookieConfig().setDomain("ente.example.it");
        MockHttpServletRequest request = new MockHttpServletRequest(context);
        request.setSecure(true);

        Cookie cookie = esegui(request);

        assertThat(cookie.getName()).isEqualTo("GOVPAY_CONSOLE_SESSIONID");
        assertThat(cookie.getPath()).isEqualTo("/govpay-console-api");
        assertThat(cookie.getDomain()).isEqualTo("ente.example.it");
        assertThat(cookie.getMaxAge()).isZero();
        assertThat(cookie.getSecure()).isTrue();
    }

    private Cookie esegui(MockHttpServletRequest request) {
        MockHttpServletResponse response = new MockHttpServletResponse();
        handler.logout(request, response, null);
        assertThat(response.getCookies()).hasSize(1);
        return response.getCookies()[0];
    }
}
