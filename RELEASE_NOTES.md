# GovPay Common Auth 1.0.2

Release di sicurezza e manutenzione sulla linea 1.x (Spring Boot 4.x / Spring Framework 7.x). Corregge tre comportamenti dei metodi di autenticazione che avevano effetti sulla sicurezza, quattro bug della catena di sicurezza, aggiunge `AutorizzazioneDominio` e allinea il parent POM alla 2.0.5 del BOM. Per la descrizione completa della libreria vedere le [note di rilascio della 1.0.0](https://github.com/link-it/govpay-common-auth/releases/tag/1.0.0).

## Novita' della 1.0.2

- **Sicurezza**: un'utenza disabilitata non si autentica piu' con un token `OAUTH2` valido; il limite dei tentativi di login non si fida piu' di `X-Forwarded-For`; confronto degli hash delle password in tempo costante.
- **Correzioni**: entry point del progetto usato dalla catena (#10), login escluso dal CSRF anche con un context path (#10), nessuna sessione HTTP per le richieste anonime respinte con 401 (#12), logout `FORM`/`SPID` e `OAUTH2` di nuovo utilizzabili insieme, memoria del rate limiter limitata.
- **Novita'**: `AutorizzazioneDominio` per la regola comune "tutti i domini oppure il dominio specifico"; metadati delle proprieta' `govpay.auth.*` inclusi nel jar.
- **Deprecata** `govpay.auth.ldap.password-attribute-name`, mai letta (#10).
- **Parent POM `govpay-bom` allineato alla 2.0.5** (era 2.0.3): Spring Boot 4.1.3, Spring Framework 7.0.11, Spring Security 7.1.3, Jackson 3.3.0, Logback 1.6.8, Micrometer 1.17.3, con le relative correzioni di sicurezza.
- **Pipeline**: upload dell'SBOM su Dependency-Track, `sonarqube-scan-action@v8`, OWASP Dependency-Check 13.0.0, pipeline attiva anche sui rami di linea `3.10.x` e `3.11.x`.

## Funzionalita'

Libreria Spring Boot **auto-configurata**: registra una **filter chain di sicurezza unica** che rileva automaticamente il metodo di autenticazione dalla request, lasciando al consumer solo l'implementazione di una SPI minimale.

### Metodi di autenticazione

Ogni metodo è disabilitato di default e si attiva con `govpay.auth.<metodo>.enabled=true`:

- **`BASIC`** — Basic Auth (username/password) verificata localmente
- **`LDAP`** — Basic Auth verificata su server LDAP esterno
- **`FORM`** — Login JSON `POST /auth/login` + sessione + CSRF cookie
- **`SSL`** — mTLS, certificato client X.509 nativo
- **`SSL_HEADER`** — Certificato client inoltrato via header da reverse proxy
- **`HEADER`** — Principal in header HTTP (pre-auth da proxy)
- **`API_KEY`** — Coppia id/key in header
- **`SPID`** — Principal SPID in header (IdP/shibboleth upstream)
- **`SESSION`** — Principal da attributo di `HttpSession`
- **`OAUTH2`** — Bearer token JWT (resource server)
- **`PUBLIC`** — Path in permitAll (anonymous)

### SPI per il consumer

- **`GovpayPrincipalLoader`** (obbligatoria) — risolve il principal in un `AuthenticatedSubject` (password hash, abilitazione, ruoli)
- **`JsonLoginResponseWriter`** — personalizza il body della risposta di `POST /auth/login`
- **`AuthEventListener`** — riceve `onLoginSuccess` / `onLoginFailed` / `onLogout` per audit
- **`AuthenticationDetailsContributor`** — popola `Authentication.getDetails()` con attributi custom

### Caratteristiche

- **Chain unica con auto-detect** del metodo dalla request (precedenza first-wins per i pre-auth, BasicAuth valutato eagerly)
- **`application/problem+json` (RFC 9457)** ovunque: 401/403, sessione scaduta/invalida e CSRF failure; `AuthenticationEntryPoint` sostituibile dal progetto
- **CSRF a cookie** (`XSRF-TOKEN`) per la FORM, allineato al pattern SPA Angular
- **Password encoder** SHA-512 Unix crypt (`$6$`) con fallback opzionale MD5 (`$1$`)
- **Rate limiter** sul login (tentativi falliti per IP del chiamante, `request.getRemoteAddr()`, nella finestra configurabile; conteggio in memoria per nodo)
- **`AutorizzazioneDominio`**: regola comune per l'autorizzazione sui domini (tutti i domini oppure il dominio specifico)
- **Endpoint** `POST /auth/login`, `POST /auth/logout`, `POST /auth/oauth2/logout` (path configurabili)
- Tutto configurabile via property `govpay.auth.*` e sovrascrivibile dal consumer

## Stack tecnologico

- Java 21
- Spring Boot 4.1.3
- Spring Framework 7.0.11
- Spring Security 7.1.3 (core, LDAP, OAuth2 Resource Server)
- Jackson 3.3.0 (groupId `tools.jackson`)
- Parent POM `org.gov4j.govpay:govpay-bom:2.0.5`
- `jakarta.servlet-api` in scope `provided` (la porta il consumer)
- OWASP Dependency-Check 13.0.0, JaCoCo 0.8.16
- Build con Maven 3.8.1 o successivo (richiesto dal BOM)

## Pipeline CI/CD

- Build, test e code coverage (JaCoCo)
- Analisi qualita' codice su SonarCloud (`sonarqube-scan-action@v8`)
- Verifica vulnerabilita' dipendenze: OWASP Dependency-Check (NVD + OSS Index) e OSV Scanner (SARIF)
- Analisi compatibilita' licenze
- Generazione **SBOM CycloneDX** (json + xml) tramite `cyclonedx-maven-plugin` e upload su Dependency-Track
- Gating obbligatorio `build + osv-scan + sbom` prima di ogni step di deploy o release
- Cache OWASP Dependency-Check versionata sulla `owasp.plugin.version` (bump del plugin → cache invalidata) e refresh notturno del DB NVD via workflow schedulato
- Pubblicazione SNAPSHOT su Maven Central su push in `main` e nei rami di linea `3.10.x` e `3.11.x`
- Release automatica su tag con JAR firmato e archivio `release-reports-{tag}.zip` contenente report OWASP, JaCoCo, OSV, SBOM e licenze

## Artefatto Maven

```xml
<dependency>
    <groupId>org.gov4j.govpay</groupId>
    <artifactId>govpay-common-auth</artifactId>
    <version>1.0.2</version>
</dependency>
```

## Licenza

GNU GPL v3 — Copyright (c) 2014-2026 Link.it srl
