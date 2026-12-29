# frozen_string_literal: true

module TokenAuthority
  # Configuration class for TokenAuthority engine settings.
  #
  # This class manages all configuration options for the OAuth 2.1 provider,
  # including JWT settings, user authentication integration, UI customization,
  # and RFC-specific feature flags.
  #
  # Configuration is typically set in a Rails initializer using a configure block
  # that yields this configuration object.
  #
  # @example Minimal configuration
  #   TokenAuthority.configure do |config|
  #     config.active_signing_key_id = "current"
  #     config.private_signing_key = private_pem
  #     config.public_signing_keys = [{kid: "current", public_key: public_pem}]
  #
  #     config.scopes = {
  #       "read" => "Read access to your data",
  #       "write" => "Write access to your data"
  #     }
  #
  #     config.resources = {
  #       api: {
  #         resource: "https://example.com/api",
  #         resource_name: "My API",
  #         scopes_supported: %w[read write],
  #         authorization_servers: ["https://example.com"]
  #       }
  #     }
  #   end
  #
  # @since 0.2.0
  class Configuration
    # ==========================================================================
    # General
    # ==========================================================================

    # HMAC key for deriving confidential-client secrets, independent of JWT signing.
    attr_accessor :secret_key

    # ID of the public_signing_keys entry for the active signer.
    attr_accessor :active_signing_key_id

    # Set to an unencrypted RSA private PEM (at least 2048 bits) from a secret store.
    # Assignment parses the PEM; the getter returns the parsed key or nil.
    attr_reader :private_signing_key

    # @!attribute [rw] public_signing_keys
    #   Public RSA PEMs to publish for signature verification. Give each key a unique
    #   string ID; keep old and new public keys here together during rotation.
    #   Entries accept symbol or string field names. If both forms of a field
    #   are present, the symbol takes precedence.
    #   Assign a new array to update the published keys. Assignment validates the
    #   whole array before replacing the read-only snapshot.
    #   @example
    #     config.public_signing_keys = [{kid: "key-2026-01", public_key: public_pem}]
    #   @return [Array<Hash>] public key entries (default: empty)
    attr_reader :public_signing_keys

    # @!attribute [rw] event_logging_enabled
    #   Enable structured event logging for OAuth flows and security events.
    #   @return [Boolean] true if enabled (default: true)
    attr_accessor :event_logging_enabled

    # @!attribute [rw] event_logging_debug_events
    #   Enable debug-level event logging for troubleshooting.
    #   @return [Boolean] true if enabled (default: false)
    attr_accessor :event_logging_debug_events

    # @!attribute [rw] instrumentation_enabled
    #   Enable ActiveSupport::Notifications instrumentation for performance monitoring.
    #   @return [Boolean] true if enabled (default: true)
    attr_accessor :instrumentation_enabled

    # ==========================================================================
    # User Authentication
    # ==========================================================================

    # @!attribute [rw] authenticatable_controller
    #   The controller class name that provides authentication methods.
    #   Must implement `authenticate_user!` and `current_user` methods.
    #   @return [String] controller class name (default: "ApplicationController")
    attr_accessor :authenticatable_controller

    # @!attribute [rw] user_class
    #   The user model class name in the host application.
    #   @return [String] user class name (default: "User")
    attr_accessor :user_class

    # ==========================================================================
    # UI/Layout
    # ==========================================================================

    # @!attribute [rw] consent_page_layout
    #   The layout to use for the OAuth consent screen.
    #   @return [String] layout name (default: "application")
    attr_accessor :consent_page_layout

    # @!attribute [rw] error_page_layout
    #   The layout to use for OAuth error pages.
    #   @return [String] layout name (default: "application")
    attr_accessor :error_page_layout

    # ==========================================================================
    # Scopes
    # ==========================================================================

    # @!attribute [rw] scopes
    #   Hash mapping scope strings to human-readable descriptions.
    #   Set to nil or empty hash to disable scopes.
    #   @example
    #     config.scopes = {
    #       "read" => "Read access to your data",
    #       "write" => "Write access to your data"
    #     }
    #   @return [Hash{String => String}, nil] scope mappings
    attr_accessor :scopes

    # @!attribute [rw] require_scope
    #   Whether clients must include a scope parameter in authorization requests.
    #   @return [Boolean] true if scope is required (default: true)
    attr_accessor :require_scope

    # ==========================================================================
    # Resources (RFC 9728 / RFC 8707)
    # ==========================================================================

    # @!attribute [rw] resources
    #   Protected resource metadata keyed by resource identifier (RFC 9728).
    #
    #   Maps resource symbols to metadata hashes. When a request arrives at
    #   the /.well-known/oauth-protected-resource endpoint, the controller extracts
    #   the subdomain and looks it up in this hash. If no match is found, the first
    #   resource in the hash is used as the default.
    #
    #   With one resource, all metadata requests use that entry regardless of subdomain.
    #
    #   Each entry must include the :resource field (required per RFC 9728). The
    #   validate! method raises ConfigurationError if any entry is missing this field.
    #   All other fields are optional and will be omitted from responses if not set.
    #
    #   == Available Resource Options
    #
    #   [resource]                  (Required) The protected resource URI. Used as the
    #                               audience (aud) claim in JWT access tokens.
    #   [resource_name]             Human-readable name shown on the consent screen.
    #   [scopes_supported]          Array of scope strings this resource accepts.
    #   [authorization_servers]     Array of authorization server URLs. The first entry
    #                               is used as the issuer (iss) claim if token_issuer_url
    #                               is not set. Also appears in RFC 9728 metadata responses.
    #   [bearer_methods_supported]  Array of supported bearer token methods (e.g., ["header"]).
    #   [jwks_uri]                  URI for the JSON Web Key Set endpoint.
    #   [resource_documentation]    URL for API documentation.
    #   [resource_policy_uri]       URL for the privacy policy.
    #   [resource_tos_uri]          URL for terms of service.
    #
    #   @example Single resource with all options
    #     config.resources = {
    #       api: {
    #         resource: "https://example.com/api",
    #         resource_name: "Example API",
    #         scopes_supported: %w[read write admin],
    #         authorization_servers: ["https://example.com"],
    #         bearer_methods_supported: ["header"],
    #         jwks_uri: "https://example.com/.well-known/jwks.json",
    #         resource_documentation: "https://example.com/docs/api",
    #         resource_policy_uri: "https://example.com/privacy",
    #         resource_tos_uri: "https://example.com/terms"
    #       }
    #     }
    #
    #   @example Multi-resource deployment with subdomains
    #     config.resources = {
    #       api: {
    #         resource: "https://api.example.com",
    #         resource_name: "REST API",
    #         scopes_supported: %w[api:read api:write],
    #         authorization_servers: ["https://auth.example.com"]
    #       },
    #       mcp: {
    #         resource: "https://mcp.example.com",
    #         resource_name: "MCP Server",
    #         scopes_supported: %w[mcp:tools mcp:prompts mcp:resources],
    #         authorization_servers: ["https://auth.example.com"]
    #       }
    #     }
    #
    #   @return [Hash{Symbol => Hash}, nil] resource identifier to metadata mapping
    attr_accessor :resources

    # @!attribute [rw] require_resource
    #   Whether clients must include a resource parameter in authorization requests.
    #   @return [Boolean] true if resource is required (default: true)
    attr_accessor :require_resource

    # ==========================================================================
    # JWT Access Tokens (RFC 9068)
    # ==========================================================================

    # @!attribute [rw] token_audience_url
    #   The exact audience to grant when clients omit `resource` and
    #   `require_resource` is false. It need not be a registered resource.
    #   @return [String, nil]
    attr_accessor :token_audience_url

    # @!attribute [rw] expected_access_token_audience
    #   The exact audience accepted by this application's protected API.
    #   Set it when the API is not the optional-mode default or the sole resource
    #   in required mode. It does not affect which resources the issuer grants.
    #   @return [String, nil]
    attr_accessor :expected_access_token_audience

    # @!attribute [rw] token_issuer_url
    #   The issuer (iss) claim for JWT access tokens per RFC 9068.
    #   Identifies the authorization server that issued the token.
    #   @return [String, nil] the issuer URL
    attr_accessor :token_issuer_url

    # @!attribute [rw] default_access_token_duration
    #   Default lifetime for access tokens in seconds.
    #   @return [Integer] duration in seconds (default: 300)
    attr_accessor :default_access_token_duration

    # @!attribute [rw] default_refresh_token_duration
    #   Default lifetime for refresh tokens in seconds.
    #   @return [Integer] duration in seconds (default: 1,209,600)
    attr_accessor :default_refresh_token_duration

    # ==========================================================================
    # Server Metadata (RFC 8414)
    # ==========================================================================

    # @!attribute [rw] authorization_server_documentation
    #   URL for service documentation in authorization server metadata per RFC 8414.
    #   @return [String, nil] documentation URL
    attr_accessor :authorization_server_documentation

    # ==========================================================================
    # Dynamic Client Registration (RFC 7591)
    # ==========================================================================

    # @!attribute [rw] dcr_enabled
    #   Enable dynamic client registration per RFC 7591.
    #   @return [Boolean] true if enabled (default: true)
    attr_accessor :dcr_enabled

    # @!attribute [rw] dcr_require_initial_access_token
    #   Require initial access token for client registration per RFC 7591.
    #   @return [Boolean] true if required (default: false)
    attr_accessor :dcr_require_initial_access_token

    # @!attribute [rw] dcr_initial_access_token_validator
    #   Callable object to validate initial access tokens.
    #   Should accept a token string and return true/false.
    #   @return [Proc, nil] validator callable
    attr_accessor :dcr_initial_access_token_validator

    # @!attribute [rw] dcr_allowed_grant_types
    #   Array of grant types allowed during client registration per RFC 7591.
    #   @return [Array<String>] allowed grant types
    attr_accessor :dcr_allowed_grant_types

    # @!attribute [rw] dcr_allowed_response_types
    #   Array of response types allowed during client registration per RFC 7591.
    #   @return [Array<String>] allowed response types
    attr_accessor :dcr_allowed_response_types

    # @!attribute [rw] dcr_allowed_scopes
    #   Array of scopes allowed during client registration per RFC 7591.
    #   @return [Array<String>, nil] allowed scopes
    attr_accessor :dcr_allowed_scopes

    # @!attribute [rw] dcr_allowed_token_endpoint_auth_methods
    #   Array of token endpoint authentication methods allowed per RFC 7591.
    #   @return [Array<String>] allowed auth methods
    attr_accessor :dcr_allowed_token_endpoint_auth_methods

    # @!attribute [rw] dcr_client_secret_expiration
    #   Duration in seconds before client secrets expire, or nil for no expiration.
    #   @return [Integer, nil] expiration duration in seconds
    attr_accessor :dcr_client_secret_expiration

    # @!attribute [rw] dcr_software_statement_jwks
    #   JWKS for verifying software statements during registration per RFC 7591.
    #   @return [Hash, nil] JWKS
    attr_accessor :dcr_software_statement_jwks

    # @!attribute [rw] dcr_software_statement_required
    #   Require software statements during client registration per RFC 7591.
    #   @return [Boolean] true if required (default: false)
    attr_accessor :dcr_software_statement_required

    # @!attribute [rw] dcr_jwks_cache_ttl
    #   Time-to-live for cached JWKS in seconds.
    #   @return [Integer] TTL in seconds (default: 3600)
    attr_accessor :dcr_jwks_cache_ttl

    # ==========================================================================
    # Client Metadata Document (draft-ietf-oauth-client-id-metadata-document)
    # ==========================================================================

    # @!attribute [rw] client_metadata_document_enabled
    #   Enable support for client metadata documents (URL-based client IDs).
    #   @return [Boolean] true if enabled (default: true)
    attr_accessor :client_metadata_document_enabled

    # @!attribute [rw] client_metadata_document_cache_ttl
    #   Time-to-live for cached client metadata documents in seconds.
    #   @return [Integer] TTL in seconds (default: 3600)
    attr_accessor :client_metadata_document_cache_ttl

    # @!attribute [rw] client_metadata_document_max_response_size
    #   Maximum size in bytes for client metadata document HTTP responses.
    #   @return [Integer] max size in bytes (default: 5120)
    attr_accessor :client_metadata_document_max_response_size

    # @!attribute [rw] client_metadata_document_allowed_hosts
    #   Whitelist of hosts allowed for client metadata document URLs.
    #   @return [Array<String>, nil] allowed hosts
    attr_accessor :client_metadata_document_allowed_hosts

    # @!attribute [rw] client_metadata_document_blocked_hosts
    #   Blacklist of hosts blocked for client metadata document URLs.
    #   @return [Array<String>] blocked hosts (default: [])
    attr_accessor :client_metadata_document_blocked_hosts

    # @!attribute [rw] client_metadata_document_connect_timeout
    #   Connection timeout in seconds for fetching client metadata documents.
    #   @return [Integer] timeout in seconds (default: 5)
    attr_accessor :client_metadata_document_connect_timeout

    # @!attribute [rw] client_metadata_document_read_timeout
    #   Read timeout in seconds for fetching client metadata documents.
    #   @return [Integer] timeout in seconds (default: 5)
    attr_accessor :client_metadata_document_read_timeout

    def initialize
      # General
      self.public_signing_keys = []
      @event_logging_enabled = true
      @event_logging_debug_events = false
      @instrumentation_enabled = true

      # User Authentication
      @authenticatable_controller = "ApplicationController"
      @user_class = "User"

      # UI/Layout
      @consent_page_layout = "application"
      @error_page_layout = "application"

      # Scopes
      @scopes = {}
      @require_scope = true

      # Resources
      @resources = {}
      @require_resource = true

      # JWT Access Tokens (RFC 9068)
      @token_audience_url = nil
      @expected_access_token_audience = nil
      @token_issuer_url = nil
      @default_access_token_duration = 300 # 5 minutes in seconds
      @default_refresh_token_duration = 1_209_600 # 14 days in seconds

      # Server Metadata (RFC 8414)
      @authorization_server_documentation = nil

      # Dynamic Client Registration (RFC 7591)
      @dcr_enabled = true
      @dcr_require_initial_access_token = false
      @dcr_initial_access_token_validator = nil
      @dcr_allowed_grant_types = %w[authorization_code refresh_token]
      @dcr_allowed_response_types = %w[code]
      @dcr_allowed_scopes = nil
      @dcr_allowed_token_endpoint_auth_methods = %w[none client_secret_basic client_secret_post client_secret_jwt private_key_jwt]
      @dcr_client_secret_expiration = nil
      @dcr_software_statement_jwks = nil
      @dcr_software_statement_required = false
      @dcr_jwks_cache_ttl = 3600

      # Client Metadata Document (draft-ietf-oauth-client-id-metadata-document)
      @client_metadata_document_enabled = true
      @client_metadata_document_cache_ttl = 3600
      @client_metadata_document_max_response_size = 5120
      @client_metadata_document_allowed_hosts = nil
      @client_metadata_document_blocked_hosts = []
      @client_metadata_document_connect_timeout = 5
      @client_metadata_document_read_timeout = 5
    end

    # Checks whether the scopes feature is enabled.
    # Scopes are considered enabled when the scopes attribute is a non-empty hash.
    #
    # @return [Boolean] true if scopes are enabled
    def scopes_enabled?
      scopes.is_a?(Hash) && scopes.any?
    end

    # Checks whether resources are configured.
    # Resources are enabled when at least one resource is configured.
    #
    # @return [Boolean] true if resources are enabled
    def resources_enabled?
      resource_registry.any?
    end

    # Builds the RFC 8707 allowlist and consent-screen labels, keyed by normalized
    # resource indicators. An entry without a name uses its normalized URI.
    #
    # @return [Hash{String => String}] normalized resource URIs mapped to display names
    #
    # @example With resources configured
    #   config.resources = {
    #     api: { resource: "https://api.example.com", resource_name: "REST API" },
    #     mcp: { resource: "https://mcp.example.com", resource_name: "MCP Server" }
    #   }
    #   config.resource_registry
    #   # => { "https://api.example.com" => "REST API", "https://mcp.example.com" => "MCP Server" }
    def resource_registry
      resource_lookup.display_names
    end

    # Treats resource indicators that differ by one trailing slash as equivalent.
    # Does not apply to JWT audience comparisons.
    #
    # @param uri [String] the resource indicator
    # @return [String] the comparison key, with at most one trailing slash removed
    def normalize_resource_uri(uri)
      ResourceRegistry.normalize_uri(uri)
    end

    # @return [Hash{String => String}] normalized resource URIs mapped to their configured spelling
    # @raise [ConfigurationError] if different spellings normalize to the same URI
    def canonical_resource_uris
      resource_lookup.canonical_uris
    end

    # @api private
    attr_reader :public_signing_jwks

    def public_signing_keys=(entries)
      unless entries.is_a?(Array)
        raise ConfigurationError, "public_signing_keys must be an array"
      end

      keys_by_id = {}
      jwks = []
      snapshot = entries.each_with_index.map do |entry, index|
        label = "public_signing_keys entry #{index + 1}"
        kid = entry.fetch(:kid) { entry["kid"] } if entry.is_a?(Hash)
        unless kid.is_a?(String) && kid.valid_encoding? && kid.present?
          raise ConfigurationError, "#{label} must have a nonblank string kid"
        end
        raise ConfigurationError, "#{label} has a duplicate kid" if keys_by_id.key?(kid)

        pem = entry.fetch(:public_key) { entry["public_key"] }
        key = parse_public_signing_key(pem, label)
        kid = kid.dup.freeze
        keys_by_id[kid] = key.freeze
        jwk = JWT::JWK.new(key, kid: kid, alg: "RS256", use: "sig").export.slice(:kty, :n, :e, :kid, :alg, :use)
        jwks << jwk.transform_values(&:freeze).freeze
        {kid: kid, public_key: pem.dup.freeze}.freeze
      end

      @public_signing_keys = snapshot.freeze
      @public_signing_jwks = {keys: jwks.freeze}.freeze
      @public_signing_keys_by_id = keys_by_id.freeze
    end

    # @api private
    def public_signing_key_for(kid)
      @public_signing_keys_by_id[kid]
    end

    def private_signing_key=(pem)
      @private_signing_key = pem.nil? ? nil : parse_private_signing_key(pem)
    end

    # @api private
    def active_signer
      kid = active_signing_key_id
      unless kid.is_a?(String) && kid.valid_encoding? && kid.present?
        raise ConfigurationError, "active_signing_key_id must be a nonblank string"
      end

      key = private_signing_key
      raise ConfigurationError, "private_signing_key is required" unless key

      public_key = public_signing_key_for(kid)
      raise ConfigurationError, "active_signing_key_id is not in public_signing_keys" unless public_key
      unless key.n == public_key.n && key.e == public_key.e
        raise ConfigurationError, "private_signing_key does not match the active public key"
      end

      [kid, key]
    end

    # Checks that the authorization server is configured to issue tokens.
    #
    # @raise [ConfigurationError] if the signer, issuer, scopes, or resources are invalid
    # @return [void]
    def validate!
      if require_scope && !scopes_enabled?
        raise ConfigurationError, "require_scope is true but no scopes are configured"
      end

      resource_lookup.validate_entries!

      if require_resource && !resources_enabled?
        raise ConfigurationError, "require_resource is true but no resources are configured"
      end

      canonical_resource_uris

      if issuer_url.blank?
        raise ConfigurationError,
          "no issuer URL configured: set token_issuer_url or add authorization_servers to a resource"
      end

      active_signer
    end

    # Selects metadata by key, falling back to the first configured entry.
    # This fallback is for discovery, not token validation.
    #
    # @param resource_key [String, Symbol, nil] the subdomain or lookup key
    # @return [Hash, nil] the resource metadata, or nil if not configured
    def protected_resource_for(resource_key)
      resource_lookup.protected_resource_for(resource_key)
    end

    # Returns the conventional receiving audience when the application has not
    # specified a separate expectation. Never selects a first entry from several.
    #
    # @return [String, nil]
    def audience_url
      require_resource ? resource_lookup.sole_audience : default_access_token_audience
    end

    # Returns the exact fallback for omitted resource indicators. An explicit
    # resource request is matched against the registry instead.
    # @return [String, nil]
    def default_access_token_audience
      audience_string(token_audience_url) unless require_resource
    end

    # Returns the single audience this application accepts, or nil when it cannot
    # identify one. This value does not authorize issuance.
    # @return [String, nil]
    def access_token_audience_for
      return audience_url if expected_access_token_audience.nil?

      audience_string(expected_access_token_audience)
    end

    # @api private
    def canonicalize_resource_indicators(indicators)
      resource_lookup.canonicalize(indicators)
    end

    # Returns the effective issuer URL for JWT tokens.
    #
    # The issuer URL is determined as follows:
    # 1. If token_issuer_url is set, use that value
    # 2. Otherwise, derive from the first resource's authorization_servers
    #
    # @return [String, nil] the issuer URL, or nil if not configured
    #
    # @example Explicit issuer URL
    #   config.token_issuer_url = "https://auth.example.com"
    #   config.issuer_url  # => "https://auth.example.com"
    #
    # @example Derived from authorization_servers
    #   config.token_issuer_url = nil
    #   config.resources = { api: { authorization_servers: ["https://auth.example.com"] } }
    #   config.issuer_url  # => "https://auth.example.com"
    def issuer_url
      return token_issuer_url if token_issuer_url.present?

      # Derive from first resource's authorization_servers
      return nil unless resources.is_a?(Hash) && resources.any?

      first_resource = resources.values.first
      return nil unless first_resource.is_a?(Hash)

      auth_servers = first_resource[:authorization_servers]
      return nil unless auth_servers.is_a?(Array) && auth_servers.any?

      auth_servers.first
    end

    private

    def parse_private_signing_key(pem)
      unless pem.is_a?(String) && pem.ascii_only? &&
          pem.match?(/\A\s*-----BEGIN (PRIVATE KEY|RSA PRIVATE KEY)-----\r?\n[A-Za-z0-9+\/=\r\n]+-----END \1-----\s*\z/)
        raise ConfigurationError, "private_signing_key must contain one unencrypted private key PEM"
      end

      key = OpenSSL::PKey.read(pem, "")
      unless key.is_a?(OpenSSL::PKey::RSA) && key.private? && key.n.num_bits >= 2048
        raise ConfigurationError, "private_signing_key must contain a private RSA key of at least 2048 bits"
      end

      key.freeze
    rescue OpenSSL::PKey::PKeyError
      raise ConfigurationError, "private_signing_key contains a malformed private key", cause: nil
    end

    def parse_public_signing_key(pem, label)
      unless pem.is_a?(String) && pem.ascii_only? &&
          pem.match?(/\A\s*-----BEGIN (PUBLIC KEY|RSA PUBLIC KEY)-----\r?\n[A-Za-z0-9+\/=\r\n]+-----END \1-----\s*\z/)
        raise ConfigurationError, "#{label} must contain one public key PEM"
      end

      key = OpenSSL::PKey.read(pem, "")
      unless key.is_a?(OpenSSL::PKey::RSA) && !key.private?
        raise ConfigurationError, "#{label} must contain an RSA public key"
      end
      if key.n.num_bits < 2048
        raise ConfigurationError, "#{label} must contain an RSA key of at least 2048 bits"
      end

      key
    rescue OpenSSL::PKey::PKeyError
      raise ConfigurationError, "#{label} contains a malformed public key", cause: nil
    end

    def audience_string(value)
      value if value.is_a?(String) && value.present?
    end

    def resource_lookup
      ResourceRegistry.new(resources)
    end
  end

  class << self
    # Returns the current configuration instance.
    # Creates a new configuration with default values if one doesn't exist.
    #
    # @return [Configuration] the configuration instance
    def config
      @config ||= Configuration.new
    end

    # Yields the configuration instance for setup in initializers.
    # This is the primary way to configure TokenAuthority in a Rails application.
    #
    # @example
    #   TokenAuthority.configure do |config|
    #     config.active_signing_key_id = "current"
    #     config.private_signing_key = private_pem
    #     config.public_signing_keys = [{kid: "current", public_key: public_pem}]
    #     config.user_class = "User"
    #   end
    #
    # @yield [config] configuration block
    # @yieldparam config [Configuration] the configuration instance to modify
    # @return [void]
    def configure
      yield(config)
    end
  end
end
