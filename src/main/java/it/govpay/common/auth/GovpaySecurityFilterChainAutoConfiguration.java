package it.govpay.common.auth;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.ldap.DefaultSpringSecurityContextSource;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.ldap.authentication.BindAuthenticator;
import org.springframework.security.ldap.authentication.LdapAuthenticationProvider;
import org.springframework.security.ldap.search.FilterBasedLdapUserSearch;
import org.springframework.security.ldap.userdetails.DefaultLdapAuthoritiesPopulator;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.CsrfConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.authentication.preauth.AbstractPreAuthenticatedProcessingFilter;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationProvider;
import org.springframework.security.web.authentication.preauth.x509.X509AuthenticationFilter;
import org.springframework.security.web.authentication.logout.DelegatingLogoutSuccessHandler;
import org.springframework.security.web.authentication.logout.LogoutSuccessHandler;
import org.springframework.security.web.authentication.www.BasicAuthenticationFilter;
import org.springframework.security.core.userdetails.UserDetailsByNameServiceWrapper;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.security.web.savedrequest.NullRequestCache;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import tools.jackson.databind.ObjectMapper;

import it.govpay.common.auth.spi.AuthEventListener;
import it.govpay.common.auth.spi.AuthType;
import it.govpay.common.auth.spi.AuthenticationDetailsContributor;
import it.govpay.common.auth.spi.AuthenticatedSubject;
import it.govpay.common.auth.spi.GovpayPrincipalLoader;
import it.govpay.common.auth.spi.JsonLoginResponseWriter;

/**
 * Auto-configuration che assembla la {@link SecurityFilterChain} unica della
 * libreria con i filter dei metodi auth abilitati.
 *
 * <p>Modello: una sola chain ({@code securityMatcher("/**")}). Dentro la
 * chain coesistono filter di Spring Security (Basic, X509, LogoutFilter, ...)
 * e filter custom della libreria (JsonLogin, HeaderPreAuth, SslHeaderPreAuth,
 * ApiKey, AuthTypeStamping); ciascuno si attiva sul proprio "cue" della
 * request.
 *
 * <p>Distribuzione manager: BASIC e SSL contribuiscono al manager di default
 * della chain (entrambi sono triggerati da filter Spring built-in che usano
 * quel manager). Gli altri metodi (FORM, API_KEY, HEADER, SSL_HEADER) hanno
 * filter custom con manager dedicato, in modo da preservare la
 * discriminazione per {@code AuthType} nel loader.
 */
@AutoConfiguration(after = GovpayAuthAutoConfiguration.class)
@ConditionalOnClass(SecurityFilterChain.class)
@ConditionalOnBean(GovpayPrincipalLoader.class)
public class GovpaySecurityFilterChainAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public AuthTypeStampingFilter authTypeStampingFilter(GovpayAuthProperties properties) {
        return new AuthTypeStampingFilter(properties);
    }

    @Bean
    @ConditionalOnMissingBean
    public PrincipalCaptureFilter principalCaptureFilter() {
        return new PrincipalCaptureFilter();
    }

    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "govpay.auth.form", name = "enabled")
    public LoginRateLimiter loginRateLimiter(GovpayAuthProperties properties) {
        GovpayAuthProperties.RateLimit rl = properties.getForm().getRateLimit();
        return new LoginRateLimiter(rl.getAttempts(), Duration.ofMinutes(rl.getWindowMinutes()));
    }

    @Bean
    @ConditionalOnMissingBean(JsonLoginResponseWriter.class)
    @ConditionalOnProperty(prefix = "govpay.auth.form", name = "enabled")
    public JsonLoginResponseWriter defaultJsonLoginResponseWriter(ObjectMapper objectMapper) {
        return new DefaultJsonLoginResponseWriter(objectMapper);
    }

    @Bean
    @ConditionalOnProperty(prefix = "govpay.auth.form", name = "enabled")
    public JsonUsernamePasswordAuthenticationFilter jsonLoginFilter(
            GovpayAuthProperties properties,
            ObjectMapper objectMapper,
            JsonLoginResponseWriter responseWriter,
            AuthEventListener eventListener,
            LoginRateLimiter rateLimiter,
            AuthenticationDetailsContributor detailsContributor,
            @Qualifier("formUserDetailsService") UserDetailsService formUds,
            PasswordEncoder passwordEncoder) {
        JsonUsernamePasswordAuthenticationFilter filter = new JsonUsernamePasswordAuthenticationFilter(
                properties.getForm().getLoginPath(),
                objectMapper, responseWriter, eventListener, rateLimiter, detailsContributor);
        filter.setAuthenticationManager(new ProviderManager(daoProvider(formUds, passwordEncoder)));
        // Default in Spring Security 6+ e' RequestAttributeSecurityContextRepository:
        // non crea sessione e perde il SecurityContext al return della chain. Per FORM
        // (chiamato dal frontend che si aspetta JSESSIONID + XSRF-TOKEN) dobbiamo
        // persistere il contesto in sessione.
        filter.setSecurityContextRepository(new HttpSessionSecurityContextRepository());
        return filter;
    }

    @Bean
    @ConditionalOnProperty(prefix = "govpay.auth.header", name = "enabled")
    public HeaderPreAuthenticationFilter headerPreAuthenticationFilter(
            GovpayAuthProperties properties,
            AuthenticationDetailsContributor detailsContributor,
            @Qualifier("headerUserDetailsService") UserDetailsService headerUds) {
        HeaderPreAuthenticationFilter filter = new HeaderPreAuthenticationFilter(
                properties.getHeader().getPrincipalHeaderNames());
        filter.setAuthenticationManager(new ProviderManager(preAuthProvider(headerUds)));
        filter.setAuthenticationDetailsSource(request -> detailsContributor.buildDetails(request, AuthType.HEADER));
        return filter;
    }

    @Bean
    @ConditionalOnProperty(prefix = "govpay.auth.ssl-header", name = "enabled")
    public SslHeaderPreAuthenticationFilter sslHeaderPreAuthenticationFilter(
            GovpayAuthProperties properties,
            AuthenticationDetailsContributor detailsContributor,
            @Qualifier("sslHeaderUserDetailsService") UserDetailsService sslHeaderUds) {
        SslHeaderPreAuthenticationFilter filter = new SslHeaderPreAuthenticationFilter(properties.getSslHeader());
        filter.setAuthenticationManager(new ProviderManager(preAuthProvider(sslHeaderUds)));
        filter.setAuthenticationDetailsSource(request -> detailsContributor.buildDetails(request, AuthType.SSL_HEADER));
        return filter;
    }

    @Bean
    @ConditionalOnProperty(prefix = "govpay.auth.api-key", name = "enabled")
    public ApiKeyAuthenticationFilter apiKeyAuthenticationFilter(
            GovpayAuthProperties properties,
            AuthenticationDetailsContributor detailsContributor,
            @Qualifier("apiKeyUserDetailsService") UserDetailsService apiKeyUds,
            PasswordEncoder passwordEncoder) {
        return new ApiKeyAuthenticationFilter(
                properties.getApiKey().getIdHeaderName(),
                properties.getApiKey().getKeyHeaderName(),
                new ProviderManager(daoProvider(apiKeyUds, passwordEncoder)),
                detailsContributor);
    }

    @Bean
    @ConditionalOnProperty(prefix = "govpay.auth.spid", name = "enabled")
    public SpidPreAuthenticationFilter spidPreAuthenticationFilter(
            GovpayAuthProperties properties,
            AuthenticationDetailsContributor detailsContributor,
            @Qualifier("spidUserDetailsService") UserDetailsService spidUds) {
        SpidPreAuthenticationFilter filter = new SpidPreAuthenticationFilter(
                properties.getSpid().getPrincipalHeaderName(),
                properties.getSpid().getTinitPrefix());
        filter.setAuthenticationManager(new ProviderManager(preAuthProvider(spidUds)));
        filter.setAuthenticationDetailsSource(req -> detailsContributor.buildDetails(req, AuthType.SPID));
        return filter;
    }

    @Bean
    @ConditionalOnProperty(prefix = "govpay.auth.session", name = "enabled")
    public SessionPreAuthenticationFilter sessionPreAuthenticationFilter(
            GovpayAuthProperties properties,
            AuthenticationDetailsContributor detailsContributor,
            @Qualifier("sessionUserDetailsService") UserDetailsService sessionUds) {
        SessionPreAuthenticationFilter filter = new SessionPreAuthenticationFilter(
                properties.getSession().getSessionPrincipalAttributeName());
        filter.setAuthenticationManager(new ProviderManager(preAuthProvider(sessionUds)));
        filter.setAuthenticationDetailsSource(req -> detailsContributor.buildDetails(req, AuthType.SESSION));
        return filter;
    }

    @Bean
    @ConditionalOnProperty(prefix = "govpay.auth.ldap", name = "enabled")
    public LdapAuthenticationFilter ldapAuthenticationFilter(
            GovpayAuthProperties properties,
            AuthenticationDetailsContributor detailsContributor,
            GovpayPrincipalLoader principalLoader) {
        GovpayAuthProperties.Ldap ldap = properties.getLdap();
        if (ldap.getUrl() == null || ldap.getUrl().isBlank()) {
            throw new IllegalStateException("govpay.auth.ldap.enabled=true ma govpay.auth.ldap.url e' assente");
        }
        DefaultSpringSecurityContextSource ctxSource = new DefaultSpringSecurityContextSource(ldap.getUrl());
        if (ldap.getManagerDn() != null && !ldap.getManagerDn().isBlank()) {
            ctxSource.setUserDn(ldap.getManagerDn());
            ctxSource.setPassword(ldap.getManagerPassword());
        }
        ctxSource.afterPropertiesSet();

        BindAuthenticator bindAuthenticator = new BindAuthenticator(ctxSource);
        if (ldap.getUserDnPattern() != null && !ldap.getUserDnPattern().isBlank()) {
            bindAuthenticator.setUserDnPatterns(new String[]{ldap.getUserDnPattern()});
        }
        if (ldap.getUserSearchFilter() != null && !ldap.getUserSearchFilter().isBlank()) {
            FilterBasedLdapUserSearch search = new FilterBasedLdapUserSearch(
                    ldap.getUserSearchBase() == null ? "" : ldap.getUserSearchBase(),
                    ldap.getUserSearchFilter(),
                    ctxSource);
            bindAuthenticator.setUserSearch(search);
        }

        DefaultLdapAuthoritiesPopulator authoritiesPopulator = new DefaultLdapAuthoritiesPopulator(
                ctxSource, ldap.getGroupSearchBase());
        authoritiesPopulator.setGroupSearchFilter(ldap.getGroupSearchFilter());
        authoritiesPopulator.setRolePrefix(ldap.getRolePrefix());
        authoritiesPopulator.setConvertToUpperCase(ldap.isConvertToUpperCase());

        LdapAuthenticationProvider provider = new LdapAuthenticationProvider(bindAuthenticator, authoritiesPopulator);
        provider.setUserDetailsContextMapper(new GovpayLdapUserDetailsContextMapper(
                principalLoader, ldap.getRolePrefix(), ldap.isConvertToUpperCase()));

        return new LdapAuthenticationFilter(new ProviderManager(provider), detailsContributor);
    }

    @Bean
    @ConditionalOnMissingBean(JwtDecoder.class)
    @ConditionalOnProperty(prefix = "govpay.auth.oauth2", name = "enabled")
    public JwtDecoder govpayJwtDecoder(GovpayAuthProperties properties) {
        GovpayAuthProperties.Oauth2 oauth2 = properties.getOauth2();
        if (oauth2.getJwkSetUri() == null || oauth2.getJwkSetUri().isBlank()) {
            throw new IllegalStateException("govpay.auth.oauth2.enabled=true ma govpay.auth.oauth2.jwk-set-uri assente");
        }
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(oauth2.getJwkSetUri()).build();
        OAuth2TokenValidator<Jwt> validator = GovpayJwtValidatorFactory.createDefaultWithIssuerAudienceAndClaims(
                oauth2.getIssuer(), oauth2.getAudience(), oauth2.getClaimValidationRules());
        decoder.setJwtValidator(validator);
        return decoder;
    }

    @Bean
    @ConditionalOnMissingBean(GovpayJwtAuthenticationConverter.class)
    @ConditionalOnProperty(prefix = "govpay.auth.oauth2", name = "enabled")
    public GovpayJwtAuthenticationConverter govpayJwtAuthenticationConverter(
            GovpayAuthProperties properties,
            GovpayPrincipalLoader principalLoader) {
        return new GovpayJwtAuthenticationConverter(principalLoader, properties.getOauth2().getPrincipalClaimName());
    }

    @Bean
    @ConditionalOnMissingBean(BearerTokenProblemAuthenticationEntryPoint.class)
    @ConditionalOnProperty(prefix = "govpay.auth.oauth2", name = "enabled")
    public BearerTokenProblemAuthenticationEntryPoint bearerTokenProblemAuthenticationEntryPoint(
            GovpayAuthProperties properties,
            ObjectMapper objectMapper) {
        return new BearerTokenProblemAuthenticationEntryPoint(objectMapper, properties.getOauth2().getRealmName());
    }

    @Bean
    @ConditionalOnMissingBean(CorsConfigurationSource.class)
    @ConditionalOnProperty(prefix = "govpay.auth.cors", name = "enabled")
    public CorsConfigurationSource govpayCorsConfigurationSource(GovpayAuthProperties properties) {
        GovpayAuthProperties.Cors cors = properties.getCors();
        CorsConfiguration cfg = new CorsConfiguration();
        cfg.setAllowCredentials(cors.isAllowCredentials());
        if (cors.isAllowAllOrigin()) {
            cfg.addAllowedOriginPattern("*");
        } else {
            cfg.setAllowedOrigins(cors.getAllowOrigins());
        }
        cfg.setAllowedHeaders(cors.getAllowHeaders());
        cfg.setAllowedMethods(cors.getAllowMethods());
        cfg.setExposedHeaders(cors.getExposeHeaders());
        cfg.setMaxAge(cors.getMaxAgeSeconds());
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration(cors.getPathPattern(), cfg);
        return source;
    }

    @Bean
    @Order(50)
    public SecurityFilterChain govpaySecurityFilterChain(
            HttpSecurity http,
            ObjectProvider<AuthenticationEntryPoint> entryPointProvider,
            AccessDeniedHandler accessDeniedHandler,
            AuthTypeStampingFilter authTypeStampingFilter,
            PrincipalCaptureFilter principalCaptureFilter,
            ObjectProvider<JsonUsernamePasswordAuthenticationFilter> jsonLoginFilterProvider,
            ObjectProvider<HeaderPreAuthenticationFilter> headerFilterProvider,
            ObjectProvider<SslHeaderPreAuthenticationFilter> sslHeaderFilterProvider,
            ObjectProvider<ApiKeyAuthenticationFilter> apiKeyFilterProvider,
            ObjectProvider<SpidPreAuthenticationFilter> spidFilterProvider,
            ObjectProvider<SessionPreAuthenticationFilter> sessionFilterProvider,
            ObjectProvider<LdapAuthenticationFilter> ldapFilterProvider,
            ObjectProvider<JwtDecoder> jwtDecoderProvider,
            ObjectProvider<GovpayJwtAuthenticationConverter> jwtAuthenticationConverterProvider,
            ObjectProvider<BearerTokenProblemAuthenticationEntryPoint> bearerEntryPointProvider,
            ObjectProvider<CorsConfigurationSource> corsConfigurationSourceProvider,
            @Qualifier("basicUserDetailsService") ObjectProvider<UserDetailsService> basicUdsProvider,
            @Qualifier("sslUserDetailsService") ObjectProvider<UserDetailsService> sslUdsProvider,
            PasswordEncoder passwordEncoder,
            GovpayAuthProperties properties,
            AuthEventListener eventListener,
            ObjectMapper objectMapper) throws Exception {

        GovpayAuthProperties.Form form = properties.getForm();
        boolean formEnabled = form.isEnabled();
        boolean spidEnabled = properties.getSpid().isEnabled();
        // Sessione creata IF_REQUIRED solo per FORM e SPID.
        boolean sessionAware = formEnabled || spidEnabled;
        AuthenticationEntryPoint authenticationEntryPoint = resolveEntryPoint(entryPointProvider);

        http.securityMatcher("/**")
                .exceptionHandling(eh -> eh
                        .authenticationEntryPoint(authenticationEntryPoint)
                        .accessDeniedHandler(accessDeniedHandler))
                // API REST senza redirect post-login: la richiesta rifiutata non
                // va salvata in sessione, altrimenti ogni 401 anonimo crea una
                // sessione HTTP (issue #12).
                .requestCache(rc -> rc.requestCache(new NullRequestCache()));

        corsConfigurationSourceProvider.ifAvailable(src -> {
            try {
                http.cors(c -> c.configurationSource(src));
            } catch (Exception ex) {
                throw new IllegalStateException("CORS config failed", ex);
            }
        });

        configureAuthorization(http, properties.getPublicChain(), properties.getStaticResources());
        configureHeaders(http, properties.getHeaders());
        configureSession(http, sessionAware, objectMapper);
        configureCsrf(http, form, sessionAware);
        configureChainManagerAndBuiltins(http, properties, basicUdsProvider, sslUdsProvider,
                passwordEncoder, authenticationEntryPoint);
        boolean oauth2Active = configureOauth2(http, properties.getOauth2(), jwtDecoderProvider,
                jwtAuthenticationConverterProvider, bearerEntryPointProvider);
        // Logout di sessione per i metodi session-based (FORM o SPID) e logout OIDC:
        // configurati insieme perche' condividono l'unico LogoutFilter della chain.
        configureLogout(http, form, formEnabled || spidEnabled, properties.getOauth2(), oauth2Active,
                eventListener, objectMapper);

        // Filter custom della libreria: posizionati prima/dopo Basic per ordine deterministico.
        jsonLoginFilterProvider.ifAvailable(f -> http.addFilterBefore(f, BasicAuthenticationFilter.class));
        apiKeyFilterProvider.ifAvailable(f -> http.addFilterBefore(f, BasicAuthenticationFilter.class));
        headerFilterProvider.ifAvailable(f -> http.addFilterBefore(f, BasicAuthenticationFilter.class));
        sslHeaderFilterProvider.ifAvailable(f -> http.addFilterBefore(f, BasicAuthenticationFilter.class));
        spidFilterProvider.ifAvailable(f -> http.addFilterBefore(f, BasicAuthenticationFilter.class));
        sessionFilterProvider.ifAvailable(f -> http.addFilterBefore(f, BasicAuthenticationFilter.class));
        // LDAP prima di BasicAuth: tenta LDAP-bind, su fallimento lascia il
        // fallback a BasicAuthenticationFilter (provider DAO).
        ldapFilterProvider.ifAvailable(f -> http.addFilterBefore(f, BasicAuthenticationFilter.class));
        http.addFilterAfter(authTypeStampingFilter, BasicAuthenticationFilter.class);
        // PrincipalCaptureFilter va dopo lo stamping, cosi' cattura il principal
        // anche dopo che eventuali filter custom hanno settato il SecurityContext.
        http.addFilterAfter(principalCaptureFilter, AuthTypeStampingFilter.class);

        return http.build();
    }

    /**
     * Sceglie l'entry point della catena: quello definito dal progetto, se c'e',
     * altrimenti il {@code problemAuthenticationEntryPoint} di
     * {@link GovpayAuthAutoConfiguration}. Si scarta il
     * {@link BearerTokenProblemAuthenticationEntryPoint}, usato solo dal
     * resource server OAuth2: ne deve restare esattamente uno.
     */
    static AuthenticationEntryPoint resolveEntryPoint(ObjectProvider<AuthenticationEntryPoint> entryPointProvider) {
        List<AuthenticationEntryPoint> candidates = entryPointProvider.orderedStream()
                .filter(ep -> !(ep instanceof BearerTokenProblemAuthenticationEntryPoint))
                .toList();
        if (candidates.size() != 1) {
            throw new IllegalStateException("Atteso un solo AuthenticationEntryPoint per la catena GovPay "
                    + "(escluso BearerTokenProblemAuthenticationEntryPoint), trovati " + candidates.size());
        }
        return candidates.get(0);
    }

    /**
     * Configura le regole di autorizzazione:
     * <ul>
     *   <li>Static resources (se {@code govpay.auth.static-resources.enabled}) → permitAll;</li>
     *   <li>Public chain rules (path + opzionalmente metodi HTTP) → permitAll;</li>
     *   <li>OPTIONS su {@code /**} → permitAll (CORS preflight);</li>
     *   <li>{@code anyRequest().authenticated()}.</li>
     * </ul>
     */
    private static void configureAuthorization(HttpSecurity http,
                                               GovpayAuthProperties.PublicChain publicChain,
                                               GovpayAuthProperties.StaticResources staticResources) throws Exception {
        boolean publicEnabled = publicChain.isEnabled();
        java.util.List<GovpayAuthProperties.PermitAllRule> rules =
                publicEnabled ? publicChain.getPermitAllPaths() : java.util.List.of();
        java.util.List<String> staticPaths =
                staticResources.isEnabled() ? staticResources.getPermitAllPaths() : java.util.List.of();
        http.authorizeHttpRequests(a -> {
            // CORS preflight (<intercept-url pattern="/**" access="permitAll" method="OPTIONS"/>).
            a.requestMatchers(HttpMethod.OPTIONS, "/**").permitAll();
            for (String path : staticPaths) {
                a.requestMatchers(path).permitAll();
            }
            for (GovpayAuthProperties.PermitAllRule rule : rules) {
                if (rule.getMethods() == null || rule.getMethods().isEmpty()) {
                    a.requestMatchers(rule.getPath()).permitAll();
                } else {
                    for (String method : rule.getMethods()) {
                        a.requestMatchers(HttpMethod.valueOf(method.toUpperCase()), rule.getPath()).permitAll();
                    }
                }
            }
            a.anyRequest().authenticated();
        });
    }

    private static DaoAuthenticationProvider daoProvider(UserDetailsService uds, PasswordEncoder encoder) {
        DaoAuthenticationProvider provider = new DaoAuthenticationProvider(uds);
        provider.setPasswordEncoder(encoder);
        return provider;
    }

    private static PreAuthenticatedAuthenticationProvider preAuthProvider(UserDetailsService uds) {
        PreAuthenticatedAuthenticationProvider provider = new PreAuthenticatedAuthenticationProvider();
        provider.setPreAuthenticatedUserDetailsService(new UserDetailsByNameServiceWrapper<>(uds));
        return provider;
    }

    private static void configureHeaders(HttpSecurity http,
                                         GovpayAuthProperties.Headers headers) throws Exception {
        http.headers(h -> {
            if (!headers.isContentTypeOptionsEnabled()) {
                h.contentTypeOptions(c -> c.disable());
            }
            if (!headers.isFrameOptionsEnabled()) {
                h.frameOptions(f -> f.disable());
            }
            if (!headers.isXssProtectionEnabled()) {
                h.xssProtection(x -> x.disable());
            }
        });
    }

    private static void configureSession(HttpSecurity http,
                                         boolean sessionAware,
                                         ObjectMapper objectMapper) throws Exception {
        if (sessionAware) {
            // Session invalida / scaduta -> 401 problem+json
            // (NotAuthorizedInvalidSessionStrategy + NotAuthorizedSessionInformationExpiredStrategy).
            ProblemInvalidSessionStrategy invalidSession = new ProblemInvalidSessionStrategy(objectMapper);
            ProblemSessionInformationExpiredStrategy expiredSession =
                    new ProblemSessionInformationExpiredStrategy(objectMapper);
            http.sessionManagement(s -> s
                    .sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED)
                    .sessionFixation(fixation -> fixation.changeSessionId())
                    .invalidSessionStrategy(invalidSession)
                    .maximumSessions(2)
                    .expiredSessionStrategy(expiredSession));
        } else {
            http.sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
        }
    }

    private static void configureCsrf(HttpSecurity http,
                                      GovpayAuthProperties.Form form,
                                      boolean sessionAware) throws Exception {
        if (!sessionAware) {
            http.csrf(CsrfConfigurer::disable);
            return;
        }
        CookieCsrfTokenRepository repo = CookieCsrfTokenRepository.withHttpOnlyFalse();
        repo.setCookieName(form.getCsrfCookieName());
        repo.setHeaderName(form.getCsrfHeaderName());
        // Stesso matcher del filtro di login: confronta il percorso senza context path.
        RequestMatcher loginMatcher = PathPatternRequestMatcher.withDefaults()
                .matcher(HttpMethod.POST, form.getLoginPath());
        RequestMatcher ignore = request -> {
            if (loginMatcher.matches(request)) {
                return true;
            }
            if (request.getHeader("Authorization") != null) {
                return true;
            }
            return request.getRequestedSessionId() == null;
        };
        // Handler "plain" e non lo XorCsrfTokenRequestAttributeHandler di default
        // (issue #17): il client SPA (Angular, withXsrfConfiguration) rimanda
        // nell'header il valore grezzo del cookie, che lo handler XOR rifiuta
        // perche' si aspetta il token mascherato. La protezione BREACH dello XOR
        // serve ai token scritti nel corpo delle risposte; qui il token viaggia
        // solo nel cookie. Il token resta differito: non e' generato a ogni richiesta.
        CsrfTokenRequestAttributeHandler requestHandler = new CsrfTokenRequestAttributeHandler();
        http.csrf(c -> c.csrfTokenRepository(repo)
                .csrfTokenRequestHandler(requestHandler)
                .ignoringRequestMatchers(ignore));
    }

    /**
     * Costruisce il manager di default della chain (usato da BasicAuthenticationFilter
     * e X509AuthenticationFilter) con i provider per BASIC e SSL, e attiva
     * i corrispondenti filter built-in di Spring Security.
     */
    private static void configureChainManagerAndBuiltins(
            HttpSecurity http,
            GovpayAuthProperties properties,
            ObjectProvider<UserDetailsService> basicUdsProvider,
            ObjectProvider<UserDetailsService> sslUdsProvider,
            PasswordEncoder passwordEncoder,
            AuthenticationEntryPoint entryPoint) throws Exception {
        List<AuthenticationProvider> providers = new ArrayList<>();
        boolean basicActive = properties.getBasic().isEnabled() && basicUdsProvider.getIfAvailable() != null;
        boolean sslActive = properties.getSsl().isEnabled() && sslUdsProvider.getIfAvailable() != null;
        if (basicActive) {
            providers.add(daoProvider(basicUdsProvider.getObject(), passwordEncoder));
        }
        if (sslActive) {
            providers.add(preAuthProvider(sslUdsProvider.getObject()));
        }
        if (!providers.isEmpty()) {
            http.authenticationManager(new ProviderManager(providers));
        }
        if (basicActive) {
            http.httpBasic(b -> b.authenticationEntryPoint(entryPoint));
        }
        if (sslActive) {
            String regex = properties.getSsl().getSubjectPrincipalRegex();
            http.x509(x -> x
                    .subjectPrincipalRegex(regex)
                    .userDetailsService(sslUdsProvider.getObject()));
        }
    }

    /**
     * Configura l'unico {@code LogoutFilter} della chain:
     * <ul>
     *   <li>logout di sessione ({@code POST form.logout-path}) per i metodi
     *       session-based (FORM e SPID): invalida la sessione, cancella il cookie
     *       di sessione (nome, path e dominio configurati) e il cookie CSRF,
     *       risponde 204;</li>
     *   <li>logout OIDC ({@code POST oauth2.logout-path}) se OAUTH2 e' attivo e
     *       sono configurati {@code logout-uri} e {@code post-logout-redirect-uri}:
     *       risponde con l'URL di logout dell'IdP.</li>
     * </ul>
     * I due logout possono coesistere: matcher in OR e success handler scelto
     * in base al path. Configurarli con due chiamate separate a
     * {@code http.logout(...)} farebbe vincere l'ultima (stesso configurer).
     */
    private static void configureLogout(HttpSecurity http,
                                        GovpayAuthProperties.Form form,
                                        boolean sessionLogoutEnabled,
                                        GovpayAuthProperties.Oauth2 oauth2,
                                        boolean oauth2Active,
                                        AuthEventListener eventListener,
                                        ObjectMapper objectMapper) throws Exception {
        LinkedHashMap<RequestMatcher, LogoutSuccessHandler> handlers = new LinkedHashMap<>();
        if (sessionLogoutEnabled) {
            handlers.put(PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, form.getLogoutPath()),
                    new GovpayLogoutSuccessHandler(eventListener));
        }
        if (oauth2Active
                && oauth2.getLogoutUri() != null && !oauth2.getLogoutUri().isBlank()
                && oauth2.getPostLogoutRedirectUri() != null && !oauth2.getPostLogoutRedirectUri().isBlank()) {
            handlers.put(PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, oauth2.getLogoutPath()),
                    new Oauth2LogoutSuccessHandler(
                            oauth2.getLogoutUri(), oauth2.getPostLogoutRedirectUri(), objectMapper));
        }
        if (handlers.isEmpty()) {
            return;
        }
        RequestMatcher logoutMatcher = new OrRequestMatcher(new ArrayList<>(handlers.keySet()));
        DelegatingLogoutSuccessHandler successHandler = new DelegatingLogoutSuccessHandler(handlers);
        successHandler.setDefaultLogoutSuccessHandler(handlers.values().iterator().next());
        http.logout(l -> {
            l.logoutRequestMatcher(logoutMatcher)
                    .logoutSuccessHandler(successHandler)
                    .invalidateHttpSession(true)
                    .clearAuthentication(true);
            if (sessionLogoutEnabled) {
                // Cookie di sessione con nome, path e dominio effettivi (issue #16).
                // Il cookie CSRF lo rimuove il CsrfLogoutHandler che CsrfConfigurer
                // aggiunge al logout, con il path del CookieCsrfTokenRepository.
                l.addLogoutHandler(new SessionCookieClearingLogoutHandler());
            }
        });
    }

    /**
     * Configura OAuth2 Resource Server (JWT) con decoder/validator,
     * converter SPI-based per il mapping principal → Utenza locale ed entry point
     * problem+json con WWW-Authenticate Bearer. Il logout OIDC e' configurato
     * da {@link #configureLogout}.
     *
     * @return {@code true} se il resource server e' stato configurato
     */
    private static boolean configureOauth2(HttpSecurity http,
                                           GovpayAuthProperties.Oauth2 oauth2,
                                           ObjectProvider<JwtDecoder> jwtDecoderProvider,
                                           ObjectProvider<GovpayJwtAuthenticationConverter> jwtAuthenticationConverterProvider,
                                           ObjectProvider<BearerTokenProblemAuthenticationEntryPoint> bearerEntryPointProvider)
            throws Exception {
        if (!oauth2.isEnabled()) {
            return false;
        }
        JwtDecoder decoder = jwtDecoderProvider.getIfAvailable();
        GovpayJwtAuthenticationConverter converter = jwtAuthenticationConverterProvider.getIfAvailable();
        BearerTokenProblemAuthenticationEntryPoint entryPoint = bearerEntryPointProvider.getIfAvailable();
        if (decoder == null || converter == null || entryPoint == null) {
            return false;
        }
        http.oauth2ResourceServer(oauth -> oauth
                .authenticationEntryPoint(entryPoint)
                .jwt(jwt -> jwt
                        .decoder(decoder)
                        .jwtAuthenticationConverter(converter)));
        return true;
    }
}
