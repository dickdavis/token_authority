# frozen_string_literal: true

require "rails_helper"

RSpec.describe "Engine JWT signing", type: :request do
  let(:config) { TokenAuthority.config.dup }
  let(:client) { create(:token_authority_client, client_type: "public") }

  before do
    allow(TokenAuthority).to receive(:config).and_return(config)
  end

  it "publishes keys that independently verify access tokens issued before and after rollover" do
    next_key = OpenSSL::PKey::RSA.generate(2048)
    config.public_signing_keys += [{kid: "next", public_key: next_key.public_to_pem}]
    old_kid = config.active_signing_key_id
    old_token = exchange.fetch("access_token")

    get "/oauth/jwks.json"
    expect(response).to have_http_status(:ok)
    published_keys = JSON.parse(response.body).fetch("keys").to_h do |jwk|
      [jwk.fetch("kid"), JWT::JWK.import(jwk).keypair]
    end
    expect(published_keys.keys).to contain_exactly(old_kid, "next")

    config.active_signing_key_id = "next"
    config.private_signing_key = next_key.private_to_pem
    new_token = exchange.fetch("access_token")

    {old_kid => old_token, "next" => new_token}.each do |kid, token|
      payload, header = JWT.decode(token, published_keys.fetch(kid), true, {algorithm: "RS256"})
      expect(header).to include("kid" => kid, "alg" => "RS256")
      expect(payload).to include("client_id" => client.public_id)
      expect(TokenAuthority::AccessToken.from_token(token)).to be_valid
    end
  end

  it "accepts RS256 authorization state and clears legacy HS256 state" do
    sign_in(create(:user))
    params = {
      client_id: client.public_id, redirect_uri: client.primary_redirect_uri, response_type: "code",
      code_challenge: Base64.urlsafe_encode64(Digest::SHA256.digest("code_verifier"), padding: false),
      code_challenge_method: "S256"
    }
    get(token_authority.authorize_path, params:)
    expect(response).to redirect_to(token_authority.new_authorization_grant_path)
    state = session[:token_authority_internal_state]
    key = config.public_signing_key_for(config.active_signing_key_id)
    _, header = JWT.decode(state, key, true, {algorithm: "RS256"})
    expect(header).to include("kid" => config.active_signing_key_id)

    get token_authority.new_authorization_grant_path
    expect(response).to have_http_status(:ok)

    allow(TokenAuthority::JsonWebToken).to receive(:encode).and_wrap_original do |encode, *args|
      legacy_token(encode.call(*args))
    end
    get(token_authority.authorize_path, params:)
    expect(response).to redirect_to(token_authority.new_authorization_grant_path)
    get token_authority.new_authorization_grant_path
    expect(response).to have_http_status(:bad_request)
    expect(session[:token_authority_internal_state]).to be_nil
  end

  it "refreshes and revokes RS256 tokens but rejects legacy HS256 tokens without changing sessions" do
    refresh_token = exchange.fetch("refresh_token")
    refresh = TokenAuthority::RefreshToken.from_token(refresh_token)
    original = TokenAuthority::Session.find_by!(refresh_token_jti: refresh.jti)
    params = {grant_type: "refresh_token", client_id: client.public_id}

    post token_authority.refresh_session_path, params: params.merge(refresh_token: legacy_token(refresh_token))
    expect(response).to have_http_status(:bad_request)
    expect(response.parsed_body).to eq("error" => "invalid_request")
    expect(original.reload).to be_created_status

    post token_authority.refresh_session_path, params: params.merge(refresh_token:)
    expect(response).to have_http_status(:ok)
    expect(original.reload).to be_refreshed_status
    rotated_token = response.parsed_body.fetch("refresh_token")
    rotated = TokenAuthority::RefreshToken.from_token(rotated_token)
    current = TokenAuthority::Session.find_by!(refresh_token_jti: rotated.jti)
    revoke_params = {client_id: client.public_id, token_type_hint: "refresh_token"}

    post token_authority.revoke_refresh_token_path, params: revoke_params.merge(token: legacy_token(rotated_token))
    expect(response).to have_http_status(:bad_request)
    expect(response.parsed_body).to eq("error" => "unsupported_token_type")
    expect(current.reload).to be_created_status

    post token_authority.revoke_refresh_token_path, params: revoke_params.merge(token: rotated_token)
    expect(response).to have_http_status(:ok)
    expect(current.reload).to be_revoked_status
  end

  def legacy_token(token)
    payload = TokenAuthority::JsonWebToken.decode(token).to_h
    JWT.encode(payload, Rails.application.secret_key_base, "HS256")
  end

  def exchange
    grant = create(:token_authority_authorization_grant, token_authority_client: client)
    post token_authority.create_session_path, params: {
      grant_type: "authorization_code", code: grant.public_id, client_id: client.public_id,
      redirect_uri: grant.redirect_uri, code_verifier: "code_verifier"
    }
    expect(response).to have_http_status(:ok)
    response.parsed_body
  end
end
