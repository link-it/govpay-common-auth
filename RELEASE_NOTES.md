# Release Notes

## 1.0.4 — 2026-12-18

Release correttiva sulla linea 1.0 (GovPay 3.10.x, Spring Boot 4.x / Spring Framework 7.x): corregge CSRF e logout della sessione FORM/SPID usata dalle SPA Angular (govpay-console-api).

### Correzioni — CSRF con il token del cookie (#17)

- Con la sessione FORM/SPID il client SPA rimanda nell'header `X-XSRF-TOKEN` il valore grezzo del cookie `XSRF-TOKEN` (Angular `withXsrfConfiguration`). Lo `XorCsrfTokenRequestAttributeHandler` di default di Spring Security si aspettava il token mascherato e rispondeva 403: logout e scritture con sessione fallivano e il logout non invalidava la sessione.
- La chain usa ora `CsrfTokenRequestAttributeHandler`; il token resta differito (il cookie non viene emesso a ogni risposta).

### Correzioni — Cookie di sessione cancellato al logout (#16)

- Il logout cancellava sempre `JSESSIONID` con path `<context>/`: con un nome configurato (`server.servlet.session.cookie.name`) il cookie restava nel browser, un `JSESSIONID` di un'altra applicazione sullo stesso host veniva cancellato e sotto un context path il path non coincideva con quello emesso da Tomcat.
- Il nuovo `SessionCookieClearingLogoutHandler` (pubblico) cancella il cookie con nome, path e dominio effettivi letti da `SessionCookieConfig` (default `JSESSIONID` e context path). Il cookie CSRF lo cancella il `CsrfLogoutHandler` di Spring Security, una sola volta.

### Compatibilita'

- Nessuna modifica a SPI, proprieta' `govpay.auth.*` ed endpoint. Parent `govpay-bom` 2.0.6 invariato: Java 21, Spring Boot 4.1.3, Spring Framework 7.0.11, Spring Security 7.1.3, Jackson 3.3.0.
- L'header `X-XSRF-TOKEN` va valorizzato con il valore del cookie `XSRF-TOKEN`, come fa Angular; un token mascherato con lo XOR non e' piu' accettato.

### Migrazione

- Nessuna azione richiesta. Chi usa un nome di cookie di sessione diverso da `JSESSIONID` (es. con piu' API sullo stesso host) ottiene la cancellazione corretta senza configurazione aggiuntiva.

### Build

- La GitHub release su tag usa il token automatico del workflow al posto del secret `GH_TOKEN`.

## 1.0.3 — 2026-12-07
Release di manutenzione sulla linea 1.x (Spring Boot 4.x / Spring Framework 7.x). Allinea il parent POM alla 2.0.6 del BOM; il codice della libreria non cambia rispetto alla 1.0.2. Per la descrizione completa della libreria vedere le [note di rilascio della 1.0.0](https://github.com/link-it/govpay-common-auth/releases/tag/1.0.0).

### Novita' della 1.0.3

- **Parent POM `govpay-bom` allineato alla 2.0.6** (era 2.0.5): Swagger v3 2.2.56 e Swagger UI 5.36.0; Spring Boot 4.1.3, Spring Framework 7.0.11, Spring Security 7.1.3 e Jackson 3.3.0 restano invariati.
- **OWASP Dependency-Check**: rimosso l'override che riattivava l'analizzatore OSS Index; vale il default del BOM, con l'analisi sul solo database NVD.

### Funzionalita'

Libreria Spring Boot **auto-configurata**: registra una **filter chain di sicurezza unica** che rileva automaticamente il metodo di autenticazione dalla request, lasciando al consumer solo l'implementazione di una SPI minimale.

#### Metodi di autenticazione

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

#### SPI per il consumer

- **`GovpayPrincipalLoader`** (obbligatoria) — risolve il principal in un `AuthenticatedSubject` (password hash, abilitazione, ruoli)
- **`JsonLoginResponseWriter`** — personalizza il body della risposta di `POST /auth/login`
- **`AuthEventListener`** — riceve `onLoginSuccess` / `onLoginFailed` / `onLogout` per audit
- **`AuthenticationDetailsContributor`** — popola `Authentication.getDetails()` con attributi custom

#### Caratteristiche

- **Chain unica con auto-detect** del metodo dalla request (precedenza first-wins per i pre-auth, BasicAuth valutato eagerly)
- **`application/problem+json` (RFC 9457)** ovunque: 401/403, sessione scaduta/invalida e CSRF failure; `AuthenticationEntryPoint` sostituibile dal progetto
- **CSRF a cookie** (`XSRF-TOKEN`) per la FORM, allineato al pattern SPA Angular
- **Password encoder** SHA-512 Unix crypt (`$6$`) con fallback opzionale MD5 (`$1$`)
- **Rate limiter** sul login (tentativi falliti per IP del chiamante, `request.getRemoteAddr()`, nella finestra configurabile; conteggio in memoria per nodo)
- **`AutorizzazioneDominio`**: regola comune per l'autorizzazione sui domini (tutti i domini oppure il dominio specifico)
- **Endpoint** `POST /auth/login`, `POST /auth/logout`, `POST /auth/oauth2/logout` (path configurabili)
- Tutto configurabile via property `govpay.auth.*` e sovrascrivibile dal consumer

### Stack tecnologico

- Java 21
- Spring Boot 4.1.3
- Spring Framework 7.0.11
- Spring Security 7.1.3 (core, LDAP, OAuth2 Resource Server)
- Jackson 3.3.0 (groupId `tools.jackson`)
- Parent POM `org.gov4j.govpay:govpay-bom:2.0.6`
- `jakarta.servlet-api` in scope `provided` (la porta il consumer)
- OWASP Dependency-Check 13.0.0, JaCoCo 0.8.16
- Build con Maven 3.8.1 o successivo (richiesto dal BOM)

### Pipeline CI/CD

- Build, test e code coverage (JaCoCo)
- Analisi qualita' codice su SonarCloud (`sonarqube-scan-action@v8`)
- Verifica vulnerabilita' dipendenze: OWASP Dependency-Check (NVD) e OSV Scanner (SARIF)
- Analisi compatibilita' licenze
- Generazione **SBOM CycloneDX** (json + xml) tramite `cyclonedx-maven-plugin` e upload su Dependency-Track
- Gating obbligatorio `build + osv-scan + sbom` prima di ogni step di deploy o release
- Cache OWASP Dependency-Check versionata sulla `owasp.plugin.version` (bump del plugin → cache invalidata) e refresh notturno del DB NVD via workflow schedulato
- Pubblicazione SNAPSHOT su Maven Central su push in `main` e nei rami di linea `3.10.x` e `3.11.x`
- Release automatica su tag con JAR firmato e archivio `release-reports-{tag}.zip` contenente report OWASP, JaCoCo, OSV, SBOM e licenze

### Artefatto Maven

```xml
<dependency>
    <groupId>org.gov4j.govpay</groupId>
    <artifactId>govpay-common-auth</artifactId>
    <version>1.0.3</version>
</dependency>
```

### Licenza

GNU GPL v3 — Copyright (c) 2014-2026 Link.it srl
