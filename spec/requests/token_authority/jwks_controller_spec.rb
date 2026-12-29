# frozen_string_literal: true

require "rails_helper"

RSpec.describe TokenAuthority::JwksController, type: :request do
  let(:published_keys) { [] }

  before do
    config = TokenAuthority.config.dup
    config.public_signing_keys = published_keys
    allow(TokenAuthority).to receive(:config).and_return(config)
  end

  it "returns 404 when no public keys are configured" do
    get "/oauth/jwks.json"

    expect(response).to have_http_status(:not_found)
    expect(response.body).to be_empty
  end

  context "with public keys configured" do
    let(:published_keys) do
      %w[current next].map do |kid|
        {kid: kid, public_key: OpenSSL::PKey::RSA.generate(2048).public_to_pem}
      end
    end

    it "serves the key set without authentication at the default mount" do
      get "/oauth/jwks.json"

      expect(response).to have_http_status(:ok)
      expect(response.media_type).to eq("application/jwk-set+json")
      expect(JSON.parse(response.body)).to eq("keys" => [
        public_jwk("current", published_keys.first.fetch(:public_key)),
        public_jwk("next", published_keys.last.fetch(:public_key))
      ])
    end

    it "serves JWKS at the custom mount only on the allowed subdomain" do
      routes = ActionDispatch::Routing::RouteSet.new
      routes.draw do
        constraints subdomain: "auth" do
          token_authority_auth_server_routes(at: "/custom/oauth2")
        end
      end
      client = ActionDispatch::Integration::Session.new(routes)
      client.host! "auth.example.com"

      client.get "/custom/oauth2/jwks.json"
      expect(client.response).to have_http_status(:ok)

      client.get "/oauth/jwks.json"
      expect(client.response).to have_http_status(:not_found)

      client.host! "api.example.com"
      client.get "/custom/oauth2/jwks.json"
      expect(client.response).to have_http_status(:not_found)
    end

    it "does not expose JWKS when the engine is mounted directly" do
      routes = ActionDispatch::Routing::RouteSet.new
      routes.draw { mount TokenAuthority::Engine => "/oauth" }
      client = ActionDispatch::Integration::Session.new(routes)

      client.get "/oauth/jwks.json"

      expect(client.response).to have_http_status(:not_found)
    end
  end

  def public_jwk(kid, pem)
    key = JWT::JWK.new(OpenSSL::PKey.read(pem)).export
    {"kid" => kid, "alg" => "RS256", "use" => "sig", "kty" => "RSA", "n" => key[:n], "e" => key[:e]}
  end
end
