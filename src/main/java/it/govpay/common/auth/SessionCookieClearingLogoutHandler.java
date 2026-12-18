package it.govpay.common.auth;

import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.logout.LogoutHandler;
import org.springframework.util.StringUtils;

import jakarta.servlet.SessionCookieConfig;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Rimuove al logout il cookie di sessione con il nome, il path e il dominio con
 * cui il container lo emette (issue #16).
 *
 * <p>I valori si leggono dal {@link SessionCookieConfig} del contesto, dove
 * Spring Boot riporta {@code server.servlet.session.cookie.name}, {@code .path}
 * e {@code .domain}. Senza configurazione valgono i default del container:
 * nome {@code JSESSIONID} e path uguale al context path ({@code /} per
 * l'applicazione alla radice).
 *
 * <p>Sostituisce {@code deleteCookies("JSESSIONID")}, che con un nome
 * personalizzato lasciava il cookie nel browser, cancellava l'eventuale
 * {@code JSESSIONID} di un'altra applicazione sullo stesso host e, con un
 * context path diverso da {@code /}, usava il path {@code <context>/} invece
 * di {@code <context>}.
 */
public class SessionCookieClearingLogoutHandler implements LogoutHandler {

    static final String NOME_DEFAULT = "JSESSIONID";

    @Override
    public void logout(HttpServletRequest request, HttpServletResponse response, Authentication authentication) {
        SessionCookieConfig config = request.getServletContext().getSessionCookieConfig();

        String nome = config != null && StringUtils.hasText(config.getName()) ? config.getName() : NOME_DEFAULT;
        String path;
        if (config != null && StringUtils.hasText(config.getPath())) {
            path = config.getPath();
        } else {
            path = StringUtils.hasText(request.getContextPath()) ? request.getContextPath() : "/";
        }

        Cookie cookie = new Cookie(nome, null);
        cookie.setPath(path);
        if (config != null && StringUtils.hasText(config.getDomain())) {
            cookie.setDomain(config.getDomain());
        }
        cookie.setMaxAge(0);
        cookie.setHttpOnly(true);
        cookie.setSecure(request.isSecure());
        response.addCookie(cookie);
    }
}
