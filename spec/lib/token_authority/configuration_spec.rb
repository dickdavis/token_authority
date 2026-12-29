# frozen_string_literal: true

require "rails_helper"

RSpec.describe TokenAuthority::Configuration do
  subject(:config) { described_class.new }

  describe "#protected_resource_for" do
    context "when resources is empty" do
      before { config.resources = {} }

      it "returns nil for nil resource key" do
        expect(config.protected_resource_for(nil)).to be_nil
      end

      it "returns nil for blank resource key" do
        expect(config.protected_resource_for("")).to be_nil
      end

      it "returns nil for any resource key" do
        expect(config.protected_resource_for("api")).to be_nil
      end
    end

    context "when resources is nil" do
      before { config.resources = nil }

      it "returns nil for any resource key" do
        expect(config.protected_resource_for("api")).to be_nil
      end
    end

    context "when resources has one entry" do
      before do
        config.resources = {
          api: {
            resource: "https://api.example.com",
            resource_name: "API"
          }
        }
      end

      it "returns the entry for nil resource key" do
        result = config.protected_resource_for(nil)
        expect(result[:resource]).to eq("https://api.example.com")
      end

      it "returns the entry for blank resource key" do
        result = config.protected_resource_for("")
        expect(result[:resource]).to eq("https://api.example.com")
      end

      it "returns the entry for matching symbol key" do
        result = config.protected_resource_for("api")
        expect(result[:resource]).to eq("https://api.example.com")
      end

      it "returns the entry (fallback) for non-matching key" do
        result = config.protected_resource_for("unknown")
        expect(result[:resource]).to eq("https://api.example.com")
      end
    end

    context "when resources has multiple entries" do
      before do
        config.resources = {
          api: {
            resource: "https://api.example.com",
            resource_name: "REST API"
          },
          mcp: {
            resource: "https://mcp.example.com",
            resource_name: "MCP Server"
          }
        }
      end

      it "returns first entry for nil resource key" do
        result = config.protected_resource_for(nil)
        expect(result[:resource]).to eq("https://api.example.com")
      end

      it "returns first entry for blank resource key" do
        result = config.protected_resource_for("")
        expect(result[:resource]).to eq("https://api.example.com")
      end

      it "returns the matching resource config for 'api'" do
        result = config.protected_resource_for("api")
        expect(result[:resource]).to eq("https://api.example.com")
      end

      it "returns the matching resource config for 'mcp'" do
        result = config.protected_resource_for("mcp")
        expect(result[:resource]).to eq("https://mcp.example.com")
      end

      it "returns first entry (fallback) for unconfigured resource key" do
        result = config.protected_resource_for("unknown")
        expect(result[:resource]).to eq("https://api.example.com")
      end
    end

    context "with string keys passed to lookup" do
      before do
        config.resources = {
          api: {resource: "https://api.example.com"}
        }
      end

      it "converts string to symbol for lookup" do
        result = config.protected_resource_for("api")
        expect(result[:resource]).to eq("https://api.example.com")
      end
    end
  end

  describe "#scopes_enabled?" do
    it "returns false when scopes is nil" do
      config.scopes = nil
      expect(config.scopes_enabled?).to be false
    end

    it "returns false when scopes is empty hash" do
      config.scopes = {}
      expect(config.scopes_enabled?).to be false
    end

    it "returns true when scopes has entries" do
      config.scopes = {"read" => "Read access"}
      expect(config.scopes_enabled?).to be true
    end
  end

  describe "#resources_enabled?" do
    it "returns false when resources is empty" do
      config.resources = {}
      expect(config.resources_enabled?).to be false
    end

    it "returns true when resources is configured" do
      config.resources = {
        api: {resource: "https://api.example.com", resource_name: "API"}
      }
      expect(config.resources_enabled?).to be true
    end
  end

  describe "#resource_registry" do
    context "when resources is empty" do
      before { config.resources = {} }

      it "returns empty hash" do
        expect(config.resource_registry).to eq({})
      end
    end

    context "when resources is nil" do
      before { config.resources = nil }

      it "returns empty hash" do
        expect(config.resource_registry).to eq({})
      end
    end

    context "when resources is configured" do
      before do
        config.resources = {
          api: {resource: "https://api.example.com", resource_name: "REST API"},
          mcp: {resource: "https://mcp.example.com", resource_name: "MCP Server"}
        }
      end

      it "returns mapping from all resource URIs to names" do
        expect(config.resource_registry).to eq({
          "https://api.example.com" => "REST API",
          "https://mcp.example.com" => "MCP Server"
        })
      end
    end

    context "when resource has no resource_name" do
      before do
        config.resources = {
          api: {resource: "https://api.example.com"}
        }
      end

      it "uses the resource URI as the display name" do
        expect(config.resource_registry).to eq({
          "https://api.example.com" => "https://api.example.com"
        })
      end
    end

    context "when resources has invalid entries" do
      before do
        config.resources = {
          api: {resource: "https://api.example.com", resource_name: "REST API"},
          invalid: nil,
          empty: {}
        }
      end

      it "skips invalid entries" do
        expect(config.resource_registry).to eq({
          "https://api.example.com" => "REST API"
        })
      end
    end

    context "when resource URIs have trailing slashes" do
      before do
        config.resources = {
          api: {resource: "https://api.example.com/", resource_name: "REST API"},
          mcp: {resource: "https://mcp.example.com/", resource_name: "MCP Server"}
        }
      end

      it "normalizes URIs by removing trailing slashes" do
        expect(config.resource_registry).to eq({
          "https://api.example.com" => "REST API",
          "https://mcp.example.com" => "MCP Server"
        })
      end
    end
  end

  describe "normalized audience collisions" do
    before do
      config.require_scope = false
      config.token_issuer_url = "https://auth.example.com"
      config.resources = {
        api: {resource: "https://api.example.com/"},
        alias_api: {resource: "https://api.example.com"}
      }
    end

    it "rejects conflicting spellings during configuration validation" do
      expect { config.validate! }.to raise_error(TokenAuthority::ConfigurationError, /conflicting resource URI spellings/)
    end

    it "does not resolve a requested resource from a conflicting configuration" do
      expect { config.canonicalize_resource_indicators(["https://api.example.com"]) }
        .to raise_error(TokenAuthority::ConfigurationError, /conflicting resource URI spellings/)
    end
  end

  describe "#normalize_resource_uri" do
    it "removes trailing slash from URI" do
      expect(config.normalize_resource_uri("https://api.example.com/")).to eq("https://api.example.com")
    end

    it "leaves URI without trailing slash unchanged" do
      expect(config.normalize_resource_uri("https://api.example.com")).to eq("https://api.example.com")
    end

    it "removes only one trailing slash" do
      expect(config.normalize_resource_uri("https://api.example.com//")).to eq("https://api.example.com/")
    end

    it "preserves path components" do
      expect(config.normalize_resource_uri("https://api.example.com/v1/")).to eq("https://api.example.com/v1")
    end

    it "returns blank string unchanged" do
      expect(config.normalize_resource_uri("")).to eq("")
    end

    it "returns nil unchanged" do
      expect(config.normalize_resource_uri(nil)).to be_nil
    end
  end

  describe "#access_token_audience_for" do
    it "does not fall back to the legacy audience for a malformed registry" do
      config.token_audience_url = "https://api.example.com"
      config.resources = {api: nil}

      expect(config.access_token_audience_for).to be_nil
    end
  end

  describe "#validate!" do
    before do
      signer = TokenAuthority.config
      config.active_signing_key_id = signer.active_signing_key_id
      config.private_signing_key = signer.private_signing_key.private_to_pem
      config.public_signing_keys = signer.public_signing_keys
    end

    it "rejects resource entries that are not hashes" do
      config.require_scope = false
      config.resources = {api: nil}

      expect { config.validate! }.to raise_error(TokenAuthority::ConfigurationError, "resource :api must be a hash")
    end

    it "raises error when require_scope is true but scopes not configured" do
      config.require_scope = true
      config.scopes = nil

      expect { config.validate! }.to raise_error(
        TokenAuthority::ConfigurationError,
        "require_scope is true but no scopes are configured"
      )
    end

    it "raises error when require_resource is true but no resources configured" do
      config.require_scope = false
      config.require_resource = true
      config.resources = {}

      expect { config.validate! }.to raise_error(
        TokenAuthority::ConfigurationError,
        "require_resource is true but no resources are configured"
      )
    end

    it "raises error when resource entry is missing the :resource field" do
      config.require_scope = false
      config.resources = {
        api: {resource_name: "API without resource URI"}
      }

      expect { config.validate! }.to raise_error(
        TokenAuthority::ConfigurationError,
        "resource :api is missing the required :resource field"
      )
    end

    it "raises error when resource entry has blank :resource field" do
      config.require_scope = false
      config.resources = {
        api: {resource: "", resource_name: "API"}
      }

      expect { config.validate! }.to raise_error(
        TokenAuthority::ConfigurationError,
        "resource :api is missing the required :resource field"
      )
    end

    it "raises error when resource entry has nil :resource field" do
      config.require_scope = false
      config.resources = {
        api: {resource: nil, resource_name: "API"}
      }

      expect { config.validate! }.to raise_error(
        TokenAuthority::ConfigurationError,
        "resource :api is missing the required :resource field"
      )
    end

    it "validates all resources and reports the first invalid one" do
      config.require_scope = false
      config.resources = {
        api: {resource: "https://api.example.com", resource_name: "API"},
        mcp: {resource_name: "MCP without resource URI"}
      }

      expect { config.validate! }.to raise_error(
        TokenAuthority::ConfigurationError,
        "resource :mcp is missing the required :resource field"
      )
    end

    it "does not raise when configuration is valid with token_issuer_url" do
      config.scopes = {"read" => "Read access"}
      config.require_scope = true
      config.resources = {api: {resource: "https://api.example.com", resource_name: "API"}}
      config.require_resource = true
      config.token_issuer_url = "https://auth.example.com"

      expect { config.validate! }.not_to raise_error
    end

    it "does not raise when configuration is valid with authorization_servers" do
      config.scopes = {"read" => "Read access"}
      config.require_scope = true
      config.resources = {
        api: {
          resource: "https://api.example.com",
          authorization_servers: ["https://auth.example.com"]
        }
      }
      config.require_resource = true
      config.token_issuer_url = nil

      expect { config.validate! }.not_to raise_error
    end

    it "does not raise when resources is empty and require_resource is false" do
      config.require_scope = false
      config.require_resource = false
      config.resources = {}
      config.token_issuer_url = "https://auth.example.com"

      expect { config.validate! }.not_to raise_error
    end

    it "does not raise when resources is nil and require_resource is false" do
      config.require_scope = false
      config.require_resource = false
      config.resources = nil
      config.token_issuer_url = "https://auth.example.com"

      expect { config.validate! }.not_to raise_error
    end

    it "raises error when no issuer URL is available" do
      config.require_scope = false
      config.require_resource = false
      config.token_issuer_url = nil
      config.resources = {}

      expect { config.validate! }.to raise_error(
        TokenAuthority::ConfigurationError,
        "no issuer URL configured: set token_issuer_url or add authorization_servers to a resource"
      )
    end

    it "raises error when resources lack authorization_servers and issuer_url is nil" do
      config.require_scope = false
      config.token_issuer_url = nil
      config.resources = {
        api: {resource: "https://api.example.com", resource_name: "API"}
      }

      expect { config.validate! }.to raise_error(
        TokenAuthority::ConfigurationError,
        "no issuer URL configured: set token_issuer_url or add authorization_servers to a resource"
      )
    end
  end

  describe "#audience_url" do
    it "returns token_audience_url in optional-resource mode" do
      config.require_resource = false
      config.token_audience_url = "https://api.example.com"
      config.resources = {
        api: {resource: "https://other.example.com"}
      }

      expect(config.audience_url).to eq("https://api.example.com")
    end

    it "derives from first resource's :resource when audience_url is nil" do
      config.token_audience_url = nil
      config.resources = {
        api: {resource: "https://api.example.com"}
      }

      expect(config.audience_url).to eq("https://api.example.com")
    end

    it "does not pick the first resource when multiple resources exist" do
      config.resources = {
        api: {resource: "https://api.example.com"},
        mcp: {resource: "https://mcp.example.com"}
      }

      expect(config.audience_url).to be_nil
    end

    it "returns nil when no resources are configured" do
      config.token_audience_url = nil
      config.resources = {}

      expect(config.audience_url).to be_nil
    end

    it "returns nil when resources is nil" do
      config.token_audience_url = nil
      config.resources = nil

      expect(config.audience_url).to be_nil
    end
  end

  describe "#issuer_url" do
    it "returns token_issuer_url when set" do
      config.token_issuer_url = "https://auth.example.com"
      config.resources = {
        api: {
          resource: "https://api.example.com",
          authorization_servers: ["https://other.example.com"]
        }
      }

      expect(config.issuer_url).to eq("https://auth.example.com")
    end

    it "derives from first resource's authorization_servers when issuer_url is nil" do
      config.token_issuer_url = nil
      config.resources = {
        api: {
          resource: "https://api.example.com",
          authorization_servers: ["https://auth.example.com", "https://backup.example.com"]
        }
      }

      expect(config.issuer_url).to eq("https://auth.example.com")
    end

    it "uses the first resource when multiple resources exist" do
      config.token_issuer_url = nil
      config.resources = {
        api: {
          resource: "https://api.example.com",
          authorization_servers: ["https://api-auth.example.com"]
        },
        mcp: {
          resource: "https://mcp.example.com",
          authorization_servers: ["https://mcp-auth.example.com"]
        }
      }

      expect(config.issuer_url).to eq("https://api-auth.example.com")
    end

    it "returns nil when no issuer is available" do
      config.token_issuer_url = nil
      config.resources = {}

      expect(config.issuer_url).to be_nil
    end

    it "returns nil when resources lack authorization_servers" do
      config.token_issuer_url = nil
      config.resources = {
        api: {resource: "https://api.example.com"}
      }

      expect(config.issuer_url).to be_nil
    end

    it "returns nil when authorization_servers is empty" do
      config.token_issuer_url = nil
      config.resources = {
        api: {resource: "https://api.example.com", authorization_servers: []}
      }

      expect(config.issuer_url).to be_nil
    end
  end

  describe "default values" do
    it "initializes resources as empty hash" do
      expect(config.resources).to eq({})
    end

    it "initializes scopes as empty hash" do
      expect(config.scopes).to eq({})
    end

    it "initializes require_scope as true" do
      expect(config.require_scope).to be true
    end

    it "initializes require_resource as true" do
      expect(config.require_resource).to be true
    end

    it "initializes token_audience_url as nil" do
      expect(config.token_audience_url).to be_nil
    end

    it "initializes dcr_enabled as true" do
      expect(config.dcr_enabled).to be true
    end

    it "initializes client_metadata_document_enabled as true" do
      expect(config.client_metadata_document_enabled).to be true
    end

    it "initializes event_logging_enabled as true" do
      expect(config.event_logging_enabled).to be true
    end

    it "initializes instrumentation_enabled as true" do
      expect(config.instrumentation_enabled).to be true
    end
  end
end
