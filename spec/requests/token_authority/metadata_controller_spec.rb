# frozen_string_literal: true

require "rails_helper"

RSpec.describe TokenAuthority::MetadataController, type: :request do
  describe "JWKS discovery" do
    let(:discovery_path) { "/.well-known/oauth-authorization-server" }
    let(:issuer_url) { "https://auth.example.com/" }
    let(:published_keys) do
      [{kid: "current", public_key: OpenSSL::PKey::RSA.generate(2048).public_to_pem}]
    end

    before do
      config = TokenAuthority.config.dup
      config.token_issuer_url = issuer_url
      config.public_signing_keys = published_keys
      allow(TokenAuthority).to receive(:config).and_return(config)
    end

    it "advertises the default JWKS route using the configured issuer and router-owned mount path" do
      host! "request.example.com"
      get discovery_path, params: {mount_path: "/other"}

      jwks_uri = response.parsed_body.fetch("jwks_uri")
      expect(jwks_uri).to eq("https://auth.example.com/oauth/jwks.json")

      get jwks_uri
      expect(response).to have_http_status(:ok)
      expect(response.media_type).to eq("application/jwk-set+json")
      expect(JSON.parse(response.body).fetch("keys").map { |key| key.fetch("kid") }).to eq(["current"])
    end

    it "advertises the JWKS route at a custom mount" do
      routes = ActionDispatch::Routing::RouteSet.new
      routes.draw do
        constraints subdomain: "auth" do
          token_authority_auth_server_routes(at: "/custom/oauth2/")
        end
      end
      client = ActionDispatch::Integration::Session.new(routes)
      client.host! "auth.example.com"
      client.get discovery_path

      jwks_uri = client.response.parsed_body.fetch("jwks_uri")
      expect(jwks_uri).to eq("https://auth.example.com/custom/oauth2/jwks.json")

      client.get jwks_uri
      expect(client.response).to have_http_status(:ok)
      expect(client.response.media_type).to eq("application/jwk-set+json")
    end

    context "with an issuer path" do
      let(:issuer_url) { "https://auth.example.com:8443/tenant" }

      it "advertises the registered JWKS path without changing the issuer" do
        get discovery_path

        metadata = response.parsed_body
        expect(metadata.fetch("issuer")).to eq(issuer_url)
        jwks_uri = metadata.fetch("jwks_uri")
        expect(jwks_uri).to eq("https://auth.example.com:8443/oauth/jwks.json")

        get jwks_uri
        expect(response).to have_http_status(:ok)
        expect(response.media_type).to eq("application/jwk-set+json")
      end
    end

    context "without published keys" do
      let(:published_keys) { [] }

      it "omits jwks_uri" do
        get discovery_path

        expect(response.parsed_body).not_to have_key("jwks_uri")
      end
    end

    ["http://auth.example.com", "https:/issuer", "https://invalid host"].each do |url|
      context "with issuer #{url.inspect}" do
        let(:issuer_url) { url }

        it "omits jwks_uri" do
          https!
          get discovery_path

          expect(response).to have_http_status(:ok)
          expect(response.parsed_body).not_to have_key("jwks_uri")
        end
      end
    end
  end

  describe "GET /.well-known/oauth-authorization-server" do
    subject(:call_endpoint) { get "/.well-known/oauth-authorization-server" }

    let!(:original_issuer_url) { TokenAuthority.config.token_issuer_url }

    before do
      TokenAuthority.config.token_issuer_url = "http://localhost:3000/"
    end

    after do
      TokenAuthority.config.token_issuer_url = original_issuer_url
    end

    it "responds with HTTP status ok" do
      call_endpoint
      expect(response).to have_http_status(:ok)
    end

    it "responds with JSON content type" do
      call_endpoint
      expect(response.content_type).to include("application/json")
    end

    it "responds with the required metadata fields" do
      call_endpoint
      body = response.parsed_body

      aggregate_failures do
        expect(body["issuer"]).to eq("http://localhost:3000")
        expect(body["authorization_endpoint"]).to eq("http://localhost:3000/oauth/authorize")
        expect(body["token_endpoint"]).to eq("http://localhost:3000/oauth/token")
        expect(body["revocation_endpoint"]).to eq("http://localhost:3000/oauth/revoke")
        expect(body["response_types_supported"]).to eq(["code"])
        expect(body["grant_types_supported"]).to eq(["authorization_code", "refresh_token"])
        expect(body["token_endpoint_auth_methods_supported"]).to eq(TokenAuthority.config.dcr_allowed_token_endpoint_auth_methods)
        expect(body["code_challenge_methods_supported"]).to eq(["S256"])
      end
    end

    context "when scopes is configured" do
      before do
        TokenAuthority.config.scopes = {"read" => "Read access", "write" => "Write access"}
      end

      after do
        TokenAuthority.config.scopes = nil
      end

      it "includes scopes_supported in the response" do
        call_endpoint
        expect(response.parsed_body["scopes_supported"]).to eq(["read", "write"])
      end
    end

    context "when service_documentation is configured" do
      before do
        TokenAuthority.config.authorization_server_documentation = "https://example.com/docs"
      end

      after do
        TokenAuthority.config.authorization_server_documentation = nil
      end

      it "includes service_documentation in the response" do
        call_endpoint
        expect(response.parsed_body["service_documentation"]).to eq("https://example.com/docs")
      end
    end
  end
end
