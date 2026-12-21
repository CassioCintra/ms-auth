# ms-auth

Servidor de autorização OAuth 2.1 + OIDC 1.0 do ecossistema **Switchboard**. Substitui o Keycloak com uma implementação própria baseada em **Spring Authorization Server**, mantendo o ecossistema Java/Spring e dando controle total sobre os claims do JWT.

> **Este serviço gerencia:** emissão e validação de tokens JWT, refresh tokens, sessões, registro de usuários, registro de clients OAuth2 e login.  
> **Os outros serviços validam:** tokens via chave pública JWKS — sem roundtrip ao ms-auth por requisição.

---

## Stack

| Componente     | Tecnologia                         |
|----------------|------------------------------------|
| Linguagem      | Java 25                            |
| Framework      | Spring Boot 4.0.6                  |
| Auth Server    | Spring Authorization Server        |
| Banco de dados | PostgreSQL 16                      |
| Migrations     | Flyway                             |
| Testes         | JUnit 5 · Mockito · Testcontainers |

---

## Arquitetura

O serviço segue **arquitetura hexagonal light**:

```
domain/
  user/    ← AuthUser, UserAlreadyExistsException
  client/  ← Client, ClientNotFoundException

application/
  port/in/   ← RegisterClientUseCase, CreateUserUseCase
  port/out/  ← UserRepository, ClientRepository, WorkspaceRoleRepository
  service/   ← ClientService, UserRegistrationService

adapter/
  in/web/
    admin/   ← AdminClientController (POST + DELETE /auth/admin/clients)
    user/    ← UserController (POST /auth/register e /auth/users)
    filter/  ← CorrelatorFilter (X-Correlator + MDC)
  out/
    persistence/
      entity/      ← UserEntity (@ElementCollection para authorities)
      UserJpaRepository, UserPersistenceAdapter
      ClientPersistenceAdapter (via JdbcRegisteredClientRepository)
      AuthUserDetailsService
    workspace/   ← WorkspaceRoleHttpAdapter (consulta o papel no ms-workspace-management)

config/
  SecurityConfig         ← filter chains, JWK, JwtDecoder, beans OAuth2
  TokenCustomizerConfig  ← injeta email e name no access token e define o aud pelos escopos (auth.audiences)
  WorkspaceTokenClaims   ← na troca de token, confere o papel e injeta workspace_id e role

infra/
  ClientSeeder  ← registra ou atualiza os clients OAuth2 de auth.bootstrap ao subir
  AdminSeeder   ← cria ou atualiza o admin de AUTH_BOOTSTRAP_ADMIN_* ao subir
```

### Regra de dependências

```
adapter/in/web  →  port/in  →  service  →  port/out  →  adapter/out/*
domain          ←  nunca importa camadas acima
```

### Dois filter chains

| Order | Chain                                    | Matcher                                                     | Auth                    |
|-------|------------------------------------------|-------------------------------------------------------------|-------------------------|
| 1     | `authorizationServerSecurityFilterChain` | `/oauth2/**`, `/.well-known/**`, `/userinfo`, `/connect/logout` | —                   |
| 2     | `defaultSecurityFilterChain`             | todo o resto                                                | form login + HTTP Basic |

---

## Rodando localmente

### Pré-requisitos

- Java 25
- Docker (PostgreSQL via container)

### 1. Criar o banco de dados

```bash
docker exec -it <id-do-container-postgres> psql -U postgres -c "CREATE DATABASE ms_auth;"
```

Ou via qualquer cliente PostgreSQL:

```sql
CREATE DATABASE ms_auth;
```

### 2. Rodar a aplicação

```bash
./mvnw spring-boot:run
```

O Flyway aplica as migrations automaticamente. Ao subir, o `ClientSeeder` registra os clients OAuth2
declarados em `auth.bootstrap` no `application.yaml`. Um client que já existe é atualizado para refletir
a configuração (secret e escopos), e um client de máquina sem secret é ignorado.

| Variável | Fallback local |
|----------|----------------|
| `AUTH_SIGNING_KEY` | vazio (gera uma chave temporária) |
| `ORDER_SERVICE_CLIENT_SECRET` | `order-service-secret` |
| `MS_WORKSPACE_MANAGEMENT_CLIENT_SECRET` | `ms-workspace-management-secret` |
| `MS_DASHBOARD_CLIENT_SECRET` | `ms-dashboard-secret` |
| `MS_FEATURE_FLAGS_MANAGEMENT_CLIENT_SECRET` | `ms-feature-flags-management-secret` |

Os fallbacks servem só para desenvolvimento. Fora dele, defina todas as variáveis.

A API ficará disponível em:

```
http://localhost:9000
```

Swagger UI: `http://localhost:9000/swagger-ui.html`

### 3. Criar usuário em desenvolvimento

O admin (`ROLE_AUTH_ADMIN`, acesso ao endpoint admin) vem de `AUTH_BOOTSTRAP_ADMIN_USERNAME` e
`AUTH_BOOTSTRAP_ADMIN_PASSWORD`. Se o usuário não existir, ele é criado; se existir, a senha é atualizada
e o papel é garantido. Sem as duas variáveis, nenhum admin é criado.

```bash
AUTH_BOOTSTRAP_ADMIN_USERNAME=admin AUTH_BOOTSTRAP_ADMIN_PASSWORD=senha1234 ./mvnw spring-boot:run
```

Outros usuários são criados pelo endpoint público:

```bash
curl -s -X POST http://localhost:9000/auth/register \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","email":"admin@dev.local","password":"senha1234","fullName":"Admin"}'
```

---

## Endpoints

### OIDC / OAuth2 (padrão — gerenciados pelo Spring Authorization Server)

| Método | Rota                                | Descrição                                                    | Auth               |
|--------|-------------------------------------|--------------------------------------------------------------|--------------------|
| `POST` | `/oauth2/token`                     | Emite tokens (client_credentials, login por senha, refresh_token, token-exchange) | client credentials |
| `GET`  | `/oauth2/jwks`                      | Chave pública RSA para validação offline de JWT              | público            |
| `GET`  | `/.well-known/openid-configuration` | Discovery OIDC                                               | público            |
| `POST` | `/oauth2/introspect`                | Introspecção de token                                        | client credentials |
| `POST` | `/oauth2/revoke`                    | Revogação de token                                           | client credentials |
| `GET`  | `/userinfo`                         | Claims do usuário autenticado (OIDC)                         | Bearer token       |

### Usuários (customizado)

| Método | Rota              | Descrição                                              | Auth                              |
|--------|-------------------|--------------------------------------------------------|-----------------------------------|
| `POST` | `/auth/register`  | Auto-cadastro — qualquer pessoa pode se registrar      | público                           |
| `POST` | `/auth/users`     | Criação interna — fluxo de convite do ms-workspace-management | Bearer (`SCOPE_users:admin`) |

### Admin (customizado)

| Método   | Rota                             | Descrição                   | Auth                          |
|----------|----------------------------------|-----------------------------|-------------------------------|
| `POST`   | `/auth/admin/clients`            | Registra novo client OAuth2 | HTTP Basic (`ROLE_AUTH_ADMIN`) |
| `DELETE` | `/auth/admin/clients/{clientId}` | Revoga/remove um client     | HTTP Basic (`ROLE_AUTH_ADMIN`) |

### Internas

Exigem token com o escopo `applications:manage`, que só o `ms-workspace-management` recebe. Aceitam apenas `client_id` no formato `app-<uuid>`.

| Método   | Rota                                        | Descrição                                        |
|----------|---------------------------------------------|--------------------------------------------------|
| `POST`   | `/internal/applications`                    | Cria o client de uma aplicação e gera o secret   |
| `POST`   | `/internal/applications/{clientId}/secret`  | Gera um secret novo                              |
| `DELETE` | `/internal/applications/{clientId}`         | Apaga o client                                   |

### Observabilidade

| Método | Rota               | Descrição    | Auth    |
|--------|--------------------|--------------|---------|
| `GET`  | `/actuator/health` | Health check | público |

---

## Como funciona

### Fluxo 1 — Client Credentials (machine-to-machine)

Usado por `order-service`, `ms-workspace-management` e `ms-dashboard`.

```
POST /oauth2/token
  Authorization: Basic <base64(clientId:clientSecret)>
  grant_type=client_credentials&scope=flags:read

  ↓ JdbcRegisteredClientRepository valida clientId + BCrypt(secret)
  ↓ Verifica escopos autorizados para o client
  ↓ Emite JWT assinado com a chave RSA
  → { access_token, token_type, expires_in, scope }
```

### Fluxo 2 — Login de pessoas (`bff-dashboard`)

O serviço não tem tela de login. O BFF recebe usuário e senha do dashboard e os envia, com o próprio secret:

```
POST /oauth2/token
  Authorization: Basic <bff-dashboard:secret>
  grant_type=urn:switchboard:params:oauth:grant-type:password
  username=<usuário ou e-mail>&password=<senha>

  ↓ PasswordGrantConverter → PasswordGrantProvider
  ↓ AuthUserDetailsService (com @, procura primeiro pelo e-mail) + BCrypt(senha)
  ↓ OAuth2TokenCustomizer injeta email e name no access_token
  → { access_token, refresh_token, expires_in }
```

| Erro                      | Motivo                                                          |
|---------------------------|-----------------------------------------------------------------|
| `invalid_grant`           | usuário ou senha incorretos, ou conta desativada (sem distinção) |
| `invalid_request`         | faltou usuário ou senha, ou foram enviados no endereço           |
| `unauthorized_client`     | o client não pode fazer login de pessoas                         |
| `temporarily_unavailable` | não foi possível consultar o usuário                             |

> O OAuth 2.1 removeu o `grant_type=password`. Este é um tipo próprio, liberado só para `bff-dashboard`. `/login`, `/oauth2/authorize` e `/connect/logout` são recusados.

### Fluxo 2b — Token por workspace (`bff-dashboard`)

O login devolve um token de identidade, sem workspace. Ao entrar ou trocar de workspace, o BFF troca esse token (RFC 8693):

```
POST /oauth2/token
  Authorization: Basic <bff-dashboard:secret>
  grant_type=urn:ietf:params:oauth:grant-type:token-exchange
  subject_token=<token de identidade>
  subject_token_type=urn:ietf:params:oauth:token-type:access_token
  audience=<id do workspace>

  ↓ GET {WORKSPACE_MANAGEMENT_URL}/workspaces/{id}/me com o token da própria pessoa
  → access_token de 5 min com workspace_id e role
```

| Erro                      | Motivo                                                       |
|---------------------------|--------------------------------------------------------------|
| `access_denied`           | a pessoa não é membro do workspace                           |
| `invalid_target`          | `audience` não é exatamente um id de workspace               |
| `invalid_request`         | o token apresentado já pertence a um workspace               |
| `temporarily_unavailable` | não foi possível consultar o papel                           |

O refresh token vale 30 min e é trocado a cada uso. **Logout:** `POST /oauth2/revoke` com o refresh token. Um token de workspace já emitido vale até vencer.

### Fluxo 3 — Validação de token pelos demais serviços

Os outros serviços **não chamam o ms-auth** a cada request. Eles validam o JWT localmente:

```
GET /oauth2/jwks  ← chave pública RSA em formato JWK
                  ← obtida uma vez no startup via issuer-uri
                  ← cada serviço verifica a assinatura offline
```

### Fluxo 4 — Registro de usuário

**Auto-cadastro** (chamado pelo dashboard frontend):

```
POST /auth/register                      ← público, sem auth
  { username, email, password, fullName }

  ↓ UserController → CreateUserUseCase
  ↓ UserRegistrationService verifica username e email duplicados (409 se existirem)
  ↓ BCrypt(password) → UserRepository.save()
  → 201 { username, email }
```

**Criação via convite** (chamado pelo ms-workspace-management):

```
POST /auth/users
  Authorization: Bearer <token com scope users:admin>
  { username, email, password, fullName }

  ↓ Spring Resource Server valida Bearer token
  ↓ hasAuthority("SCOPE_users:admin")
  ↓ mesmo fluxo do auto-cadastro
  → 201 { username, email }
```

### Fluxo 5 — Registro de client via endpoint admin

```
POST /auth/admin/clients
  Authorization: Basic <usuario:senha>   ← usuário com ROLE_AUTH_ADMIN
  { clientId, clientSecret, grantTypes, scopes }

  ↓ CSRF ignorado para /auth/admin/** (API REST)
  ↓ AdminClientController → RegisterClientUseCase
  ↓ ClientService → BCrypt(secret) → ClientRepository
  ↓ ClientPersistenceAdapter → JdbcRegisteredClientRepository
  → 201 { id, clientId }
```

### Correlator

O `CorrelatorFilter` intercepta todas as requisições HTTP:

- Lê o header `X-Correlator` (ou gera um UUID se ausente)
- Propaga via MDC — aparece em todos os logs da thread como `[correlator]`
- Devolve o valor no header `X-Correlator` da resposta

---

## Clients OAuth2 (`ClientSeeder`)

Registrados automaticamente ao subir. Idempotente — pula se já existir.

| `clientId`                | Grant type                | Escopos                      | Secret                           |
|---------------------------|---------------------------|------------------------------|----------------------------------|
| `order-service`           | client_credentials        | `flags:read`                 | `order-service-secret`           |
| `ms-workspace-management` | client_credentials        | `users:admin`, `applications:manage` | `ms-workspace-management-secret` |
| `ms-dashboard`            | client_credentials        | `flags:read`, `audit:read`   | `ms-dashboard-secret`            |
| `bff-dashboard`           | login por senha, refresh_token, token-exchange | `profile`, `email` | `bff-dashboard-secret` |

---

## Claims customizados no JWT

Para fluxos com usuário autenticado (login por senha), o `OAuth2TokenCustomizer` injeta:

```json
{
  "sub":   "5b1f2f9e-1c7a-4d3e-9b8a-2f6c1d0e4a71",
  "email": "alice@switchboard.io",
  "name":  "Alice",
  "scope": ["profile", "email"],
  "iss":   "http://localhost:9000",
  "exp":   1780243813
}
```

O `sub` é o `id` (UUID) da pessoa na tabela `users`, no login, na renovação e na troca por workspace; o nome de usuário só serve para entrar. Os logs identificam a pessoa pelo `userId` e nunca levam nome de usuário ou e-mail; um login recusado registra só o motivo.

Na troca de token por workspace, entram também `workspace_id` e `role`.

Para `client_credentials` (sem usuário), apenas claims padrão OAuth2: `sub`, `aud`, `scope`, `iss`, `exp`.

---

## Migrations Flyway

| Versão | Arquivo                                      | Conteúdo                                                                            |
|--------|----------------------------------------------|-------------------------------------------------------------------------------------|
| V1     | `V1__spring_authorization_server_schema.sql` | Tabelas `oauth2_registered_client`, `oauth2_authorization`, `oauth2_authorization_consent` |
| V2     | `V2__create_users.sql`                       | Tabelas `users` e `authorities`                                                     |
| V3     | `V3__remove_clients_of_the_login_page.sql`   | Apaga os clients `swagger-ui` e `dashboard-frontend`                                |

---

## Configuração

```yaml
spring:
  datasource:
    url: jdbc:postgresql://localhost:5432/ms_auth
    username: postgres
    password: postgres

auth:
  issuer-uri: ${AUTH_ISSUER_URI:http://localhost:9000}
  workspace-management:
    url: ${WORKSPACE_MANAGEMENT_URL:http://localhost:8082/users/v1}
    timeout: 3s

server:
  port: 9000
```

> **Chave de assinatura:** `AUTH_SIGNING_KEY` é o caminho de um arquivo PEM (PKCS#8, RSA de 2048 bits ou mais), criado com `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048`. O `kid` é derivado da chave. Sem a variável, uma chave temporária é gerada a cada início e os tokens de acesso emitidos antes deixam de valer. Com um arquivo inválido, o serviço não inicia.

---

### No cluster

As variáveis que não são segredo ficam em `k8s/common.env`. Para mudar só um valor, faça o merge na `main` com um commit `chore` (não gera versão) e rode o job `deploy` do Jenkins com o serviço e a versão em branco. Todo deploy, automático ou manual, usa as variáveis da `main` daquele momento. Senhas, secrets e a chave de assinatura vêm dos Secrets do cluster.

## Testes

```bash
./mvnw test
```

Requer Docker para os testes de integração (Testcontainers sobe PostgreSQL automaticamente).

| Tipo                | Ferramentas                       | Exemplo                        |
|---------------------|-----------------------------------|--------------------------------|
| Web slice           | `@WebMvcTest` + MockMvc           | `UserControllerTest`           |
| Web slice           | `@WebMvcTest` + MockMvc           | `AdminClientControllerTest`    |
| Serviço (unit)      | JUnit 5 + Mockito                 | `ClientServiceTest`            |
| Serviço (unit)      | JUnit 5 + Mockito                 | `UserRegistrationServiceTest`  |
| Adapter (unit)      | JUnit 5 + Mockito                 | `AuthUserDetailsServiceTest`   |
| Filtro (unit)       | `MockHttpServletRequest/Response` | `CorrelatorFilterTest`         |
| Persistência (int.) | Testcontainers (PostgreSQL real)  | `UserPersistenceAdapterTest`   |
| Smoke test          | Testcontainers (PostgreSQL real)  | `MsAuthApplicationTests`       |
| OpenAPI spec        | `@SpringBootTest` + MockMvc + Testcontainers | `OpenApiSpecGeneratorTest` |

```bash
# Gerar spec OpenAPI (requer Docker)
./mvnw test -Dtest=OpenApiSpecGeneratorTest
```

> Nunca usa H2 — todos os testes de integração rodam contra PostgreSQL real via Testcontainers.

---

## Contexto no ecossistema Switchboard

```
Fase 1 — ms-feature-flags              ✅ concluída
Fase 2 — ms-workspace-management       ✅ concluída
Fase 3 — ms-auth                       ✅ este serviço
Fase 3.1 — Adaptar ms-workspace-management para ms-auth  ✅ concluída
Fase 3.2 — Adaptar ms-feature-flags para ms-auth        ✅ concluída
Fase 4   — Spring Cloud Gateway        ✅ concluída
Fase 4.1 — OpenAPI specs + pipelines   ✅ este serviço incluído
Fase 4.2 — Dockerfiles                 ⏳
Fase 5   — ms-audit                    ⏳
Fase 6   — ms-dashboard (BFF)          ⏳
```

Documentação completa da plataforma: [`platform-ops/docs/architecture/README.md`](../platform-ops/docs/architecture/README.md)
