# TokenAuthority

Rails engine allowing apps to act as their own OAuth 2.1 provider. The goal of this project is to make standards-based authorization as simple as possible.

| Status | Standard |
|--------|----------|
| ✅ | [OAuth 2.1 IETF DRAFT](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-13) |
| ✅ | [JSON Web Token (JWT) Profile for OAuth 2.0 Access Tokens (RFC 9068)](https://datatracker.ietf.org/doc/html/rfc9068) |
| ✅ | [JSON Web Key (JWK) and JWK Set (JWKS) (RFC 7517)](https://datatracker.ietf.org/doc/html/rfc7517) — public RSA signing keys |
| ✅ | [JSON Web Algorithms (JWA) (RFC 7518)](https://datatracker.ietf.org/doc/html/rfc7518) — RS256 signing |
| ✅ | [OAuth 2.0 Authorization Server Metadata (RFC 8414)](https://datatracker.ietf.org/doc/html/rfc8414) |
| ✅ | [OAuth 2.0 Protected Resource Metadata (RFC 9728)](https://datatracker.ietf.org/doc/html/rfc9728) |
| ✅ | [OAuth 2.0 Resource Indicators (RFC 8707)](https://datatracker.ietf.org/doc/html/rfc8707) |
| ✅ | [OAuth 2.0 Dynamic Client Registration Protocol (RFC 7591)](https://datatracker.ietf.org/doc/html/rfc7591) |
| ✅ | [OAuth Client ID Metadata Documents](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-00) |

## Usage

TokenAuthority is simple to install and configure. For MCP server developers, see the [MCP Quickstart](https://github.com/dickdavis/token_authority/wiki/MCP-Quickstart) guide for a complete working example.

### Installation

Add this line to your application's Gemfile:

```ruby
gem "token_authority"
```

Install the gem, generate the required set-up files, and run the migration:

```bash
$ bundle
$ bin/rails generate token_authority:install
$ bin/rails db:migrate
```

See the [Installation Guide](https://github.com/dickdavis/token_authority/wiki/Installation-Guide) for generator options and custom configurations.

### Configuration

Configure TokenAuthority in the generated initializer. TokenAuthority is configured with dynamic client registration, client metadata documents, and resource indicators enabled by default. The following represents a minimal configuration:

```ruby
# config/initializers/token_authority.rb
TokenAuthority.configure do |config|
  config.secret_key = Rails.application.credentials.secret_key_base || Rails.application.secret_key_base
  signing = Rails.application.credentials.fetch(:token_authority)
  config.active_signing_key_id = signing.fetch(:active_signing_key_id)
  config.private_signing_key = signing.fetch(:private_signing_key)
  config.public_signing_keys = signing.fetch(:public_signing_keys)

  # Define available scopes (required by default)
  config.scopes = {
    "read" => "Read your data",
    "write" => "Create and modify your data"
  }

  # Define protected resources (required by default)
  # :resource is used as the audience (aud) claim in tokens
  # :authorization_servers provides the issuer (iss) claim
  config.resources = {
    api: {
      resource: "https://example.com/api",
      resource_name: "My API",
      scopes_supported: %w[read write],
      authorization_servers: ["https://example.com"],
      bearer_methods_supported: ["header"],
      resource_documentation: "https://example.com/docs/api",
      resource_policy_uri: "https://example.com/privacy",
      resource_tos_uri: "https://example.com/terms"
    }
  }

  config.validate!
end
```

In encrypted Rails credentials, add these fields under `token_authority`:

- `active_signing_key_id`: a unique string for the key that signs new tokens.
- `private_signing_key`: an unencrypted RSA private PEM of at least 2048 bits. Do not commit it or put it in the public key list.
- `public_signing_keys`: a list of `{kid, public_key}` entries. Include the matching public PEM with a `kid` equal to `active_signing_key_id`.

See the [Configuration Reference](https://github.com/dickdavis/token_authority/wiki/Configuration-Reference) for all available options.

### Mount the Engine

Add the engine routes to your `config/routes.rb`:

```ruby
Rails.application.routes.draw do
  token_authority_auth_server_routes
  token_authority_protected_resource_route
end
```

This exposes:
- RFC 8414 Authorization Server Metadata at `/.well-known/oauth-authorization-server`
- RFC 9728 Protected Resource Metadata at `/.well-known/oauth-protected-resource`
- OAuth endpoints at `/oauth/authorize`, `/oauth/token`, etc.
- The public JSON Web Key Set (JWKS) at `/oauth/jwks.json` when public keys are configured.

Set `config.token_issuer_url` (or the resource's first `authorization_servers` URL) to an absolute HTTPS URL. With public keys configured, authorization server metadata lists the key set URL as `jwks_uri`. The JWKS path follows the OAuth mount.

To mount the engine at a different path, use the `at` option:

```ruby
Rails.application.routes.draw do
  token_authority_auth_server_routes(at: "/auth")
  token_authority_protected_resource_route
end
```

To serve metadata for multiple resources using this well-known route, distinguish them by host. For example, configure one subdomain per resource:

```ruby
Rails.application.routes.draw do
  token_authority_auth_server_routes

  constraints subdomain: "api" do
    token_authority_protected_resource_route
  end

  constraints subdomain: "mcp" do
    token_authority_protected_resource_route
  end
end
```

> **Development Note:** Rails subdomain constraints require a real domain with proper DNS resolution. Use `lvh.me` (which resolves to `127.0.0.1`) for local development: `mcp.lvh.me:3000`, `api.lvh.me:3000`, etc. You'll also need to allow these hosts in your development config:
>
> ```ruby
> # config/environments/development.rb
> config.hosts << /.*\.lvh\.me/
> ```
>
> See the [Installation Guide](https://github.com/dickdavis/token_authority/wiki/Installation-Guide#subdomain-development-setup) for details.

### Upgrade from HS256

1. Set up the RSA keys above. Keep `config.secret_key` unchanged so existing client secrets still work.
2. Switch all instances to RS256 together. Set external token verifiers to use RS256 and the public key set.
3. Ask users to reauthorize. Old access and refresh tokens no longer work, and users with a consent screen already open must restart authorization.

### Rotate signing keys

1. Add the next public key to `public_signing_keys` with a new `kid`. Deploy it to every instance before switching. Allow time for verifiers to refresh their cached key sets.
2. Set `active_signing_key_id` and `private_signing_key` to the new pair. Keep the old public key in the list so existing tokens still work.
3. After the last instance stops using the old signer, keep its public key until the longest-lived JWT it signed has expired. Then remove the old public key from every instance.

### Access Token Audiences

By default, `config.require_resource` is `true`. Configure `config.resources` and have clients request a registered URI with the `resource` parameter. In this mode, `token_audience_url` is ignored.

To allow clients to omit `resource`, set `config.require_resource = false` and set `config.token_audience_url` to the exact audience to use on omission. This fallback does not have to appear in `config.resources`. If a client supplies a resource, it must match a registered URI in either mode; invalid or unknown resources never fall back.

TokenAuthority resolves the audience before consent and stores it on the approved grant. Code exchange and refresh use those audiences, or a permitted subset. Changing the default does not retarget an existing grant. Older grants with no stored audience require reauthorization.

### User Consent

Before issuing authorization codes, TokenAuthority displays a consent screen where users can approve or deny access to OAuth clients. The consent views are fully customizable and the layout is configurable—see [Customizing Views](https://github.com/dickdavis/token_authority/wiki/Customizing-Views) for details.

The consent screen requires user authentication. Your `authenticatable_controller` must provide two methods:

- `authenticate_user!` - Ensures the user is logged in (redirects to login if not)
- `current_user` - Returns the authenticated user

If you use [Devise](https://github.com/heartcombo/devise), these methods are already available on `ApplicationController`. For other authentication systems, see [User Authentication](https://github.com/dickdavis/token_authority/wiki/User-Authentication).

### Protecting API Endpoints

Use the `TokenAuthentication` concern to validate access tokens:

```ruby
class Api::V1::UsersController < ActionController::API
  include TokenAuthority::TokenAuthentication

  before_action :require_read_scope

  def current
    render json: { id: token_user.id, email: token_user.email }
  end

  private

  def require_read_scope
    return if token_scope.include?("read")

    render json: { error: "insufficient_scope" }, status: :forbidden
  end
end
```

Set `config.expected_access_token_audience` to the exact audience this application's API accepts. If unset, the concern uses `token_audience_url` in optional-resource mode, or the sole registered URI in required-resource mode. An unresolved expectation returns `401 Unauthorized`. Neither the controller nor the request chooses the audience.

Matching a `resource` indicator to the registry ignores one trailing slash. Access-token verification is exact, including case and trailing slashes, against the `aud` string or an entry in a well-formed `aud` array. A mismatch returns `401 Unauthorized` without revoking the session.

The concern automatically validates the access token on every request and provides:
- `token_user` - Returns the authenticated user
- `token_scope` - Returns an array of scope tokens (e.g., `["read", "write"]`), or `[]` if no scopes

See [Protecting API Endpoints](https://github.com/dickdavis/token_authority/wiki/Protecting-API-Endpoints) for error handling details.

### Event Logging

TokenAuthority emits structured events using Rails 8.1's event reporting system for monitoring, debugging, and auditing. Events cover the full OAuth lifecycle:

- Authorization requests and consent
- Token exchanges, refreshes, and revocations
- Client and token authentication
- Security events (e.g., token theft detection)

Event logging is enabled by default. Events are automatically logged to `Rails.logger`:

```
[TokenAuthority] token_authority.authorization.request.received client_id="..." client_type="public" ...
[TokenAuthority] token_authority.token.exchange.completed client_id="..." user_id=42 session_id=1 ...
[TokenAuthority] token_authority.security.token.theft_detected client_id="..." user_id=42 ...
```

See [Event Logging](https://github.com/dickdavis/token_authority/wiki/Event-Logging) for the full event reference and custom subscriber examples.

### Instrumentation

TokenAuthority emits `ActiveSupport::Notifications` instrumentation events for performance monitoring. These events provide timing data that APM tools (New Relic, Datadog, Skylight) automatically capture.

Instrumentation is enabled by default. Events are automatically logged to `Rails.logger`:

```
[TokenAuthority::Instrumentation] token_authority.session.create (15.2ms)
[TokenAuthority::Instrumentation] token_authority.jwt.encode (0.4ms) token_size=312
[TokenAuthority::Instrumentation] token_authority.client.resolve (0.5ms) client_type="registered"
```

See [Instrumentation](https://github.com/dickdavis/token_authority/wiki/Instrumentation) for the full event reference and custom subscriber examples.

### Learn More

- [Installation Guide](https://github.com/dickdavis/token_authority/wiki/Installation-Guide) - Generator options, custom table names
- [Configuration Reference](https://github.com/dickdavis/token_authority/wiki/Configuration-Reference) - All configuration options
- [User Authentication](https://github.com/dickdavis/token_authority/wiki/User-Authentication) - Custom authentication setups
- [Protecting API Endpoints](https://github.com/dickdavis/token_authority/wiki/Protecting-API-Endpoints) - Error handling, validation details
- [Customizing Views](https://github.com/dickdavis/token_authority/wiki/Customizing-Views) - Styling consent screens
- [Event Logging](https://github.com/dickdavis/token_authority/wiki/Event-Logging) - Structured events for monitoring
- [Instrumentation](https://github.com/dickdavis/token_authority/wiki/Instrumentation) - Performance monitoring with ActiveSupport::Notifications

## Development

Clone the repository and install dependencies:

```bash
git clone https://github.com/dickdavis/token-authority.git
cd token-authority
bundle install
```

Set up git hooks:

```bash
bundle exec lefthook install
```

Run the test suite:

```bash
bundle exec rspec
```

Run the linter:

```bash
bundle exec standardrb
```

Generate documentation:

```bash
bundle exec yard
```

For manual testing with the dummy app, see [Manual Testing](https://github.com/dickdavis/token_authority/wiki/Manual-Testing).

To check JWKS, start the dummy app and get a fresh access token with one of its OAuth scripts. From the repo root, run `bundle exec ruby spec/dummy/script/verify_access_token.rb` and paste the token when prompted. The script uses the dummy app’s JWKS route directly because HTTP discovery does not list `jwks_uri`. To test discovery over HTTPS, pass the exact token issuer and expected audience as arguments.

### Releasing

1. Update the version number in `lib/token_authority/version.rb`
2. Commit the version change: `git commit -am "Bump version to X.Y.Z"`
3. Run the release task: `rake release`

This will create a git tag, push the tag to GitHub, and publish the gem to RubyGems.

## Contributing

Bug reports and pull requests are welcome on GitHub at https://github.com/dickdavis/token-authority.

## License

The gem is available as open source under the terms of the [MIT License](https://opensource.org/licenses/MIT).
