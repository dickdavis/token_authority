# frozen_string_literal: true

require "rails_helper"

RSpec.describe "Access token audience binding", type: :request do
  let_it_be(:user) { create(:user) }
  let_it_be(:client) { create(:token_authority_client, client_type: "public") }

  let(:config) { TokenAuthority.config.dup }
  let(:api) { "https://api.example.com/" }
  let(:files) { "https://files.example.com" }
  let(:default_audience) { "https://default.example.com/" }
  let(:authorize_params) do
    {
      client_id: client.public_id,
      redirect_uri: client.primary_redirect_uri,
      response_type: "code",
      code_challenge: Base64.urlsafe_encode64(Digest::SHA256.digest("code_verifier"), padding: false),
      code_challenge_method: "S256",
      scope: "read"
    }
  end

  before do
    config.token_issuer_url = "http://localhost:3000/"
    config.scopes = {"read" => "Read access"}
    config.require_resource = false
    config.token_audience_url = default_audience
    config.resources = {api: {resource: api}, files: {resource: files}}
    allow(TokenAuthority).to receive(:config).and_return(config)
  end

  def authorize(**selection)
    get(token_authority.authorize_path, params: authorize_params.merge(selection))
  end

  def expect_invalid_target
    expect(Rack::Utils.parse_query(URI(response.location).query)).to include("error" => "invalid_target")
    expect(session[:token_authority_internal_state]).to be_nil
  end

  def state_resources
    TokenAuthority::JsonWebToken.decode(session[:token_authority_internal_state]).fetch(:resources)
  end

  it "selects the exact provider default outside a multi-resource registry" do
    authorize
    expect(response).to redirect_to(token_authority.new_authorization_grant_path)
    expect(state_resources).to eq([default_audience])
  end

  it "allows the provider default without a resource registry" do
    config.resources = {}
    authorize
    expect(response).to redirect_to(token_authority.new_authorization_grant_path)
    expect(state_resources).to eq([default_audience])
  end

  it "uses the registered URI rather than the default for an explicit resource" do
    authorize(resource: api.chomp("/"))
    expect(response).to redirect_to(token_authority.new_authorization_grant_path)
    expect(state_resources).to eq([api])
  end

  it "allows an explicit registered resource when the optional default is unset" do
    config.token_audience_url = nil
    authorize(resource: files)
    expect(response).to redirect_to(token_authority.new_authorization_grant_path)
    expect(state_resources).to eq([files])
  end

  it "rejects an unknown or invalid explicit resource even with a default" do
    [default_audience, "", "not-a-uri"].each do |resource|
      authorize(resource:)
      expect_invalid_target
    end
  end

  it "rejects an omission with no usable default, even for a sole registered resource" do
    config.resources = {api: {resource: api}}
    [nil, " "].each do |audience|
      config.token_audience_url = audience
      authorize
      expect_invalid_target
    end
  end

  it "ignores the provider default when an explicit registered resource is required" do
    config.require_resource = true
    authorize
    expect_invalid_target

    authorize(resource: api.chomp("/"))
    expect(response).to redirect_to(token_authority.new_authorization_grant_path)
    expect(state_resources).to eq([api])
  end

  it "requires a registry in required mode even with an explicit provider default" do
    config.require_resource = true
    config.resources = {}
    authorize(resource: default_audience)
    expect_invalid_target
  end

  it "preserves the consented default's exact spelling through exchange and refresh" do
    sign_in(user)
    approved_audience = api.chomp("/")
    config.token_audience_url = approved_audience
    authorize
    expect(response).to redirect_to(token_authority.new_authorization_grant_path)
    expect(state_resources).to eq([approved_audience])

    config.token_audience_url = files
    get token_authority.new_authorization_grant_path
    expect(response).to have_http_status(:ok)
    expect(response.body).to include(approved_audience)

    post token_authority.authorization_grants_path, params: {approve: true}
    grant = TokenAuthority::AuthorizationGrant.find_by!(token_authority_client: client, user:)
    expect(grant.resources).to eq([approved_audience])

    post token_authority.create_session_path, params: {
      grant_type: "authorization_code", code: grant.public_id, client_id: client.public_id,
      redirect_uri: client.primary_redirect_uri, code_verifier: "code_verifier"
    }
    expect(response).to have_http_status(:ok)
    access = TokenAuthority::JsonWebToken.decode(response.parsed_body.fetch("access_token"))
    expect(access).to include(aud: approved_audience, scope: "read")
    refresh = response.parsed_body.fetch("refresh_token")

    config.token_audience_url = default_audience
    post token_authority.refresh_session_path, params: {grant_type: "refresh_token", client_id: client.public_id, refresh_token: refresh}
    expect(response).to have_http_status(:ok)
    access = TokenAuthority::JsonWebToken.decode(response.parsed_body.fetch("access_token"))
    expect(access).to include(aud: approved_audience, scope: "read")
    rotated = TokenAuthority::JsonWebToken.decode(response.parsed_body.fetch("refresh_token"))
    expect(rotated[:aud]).to eq(config.issuer_url)
    expect(grant.reload.resources).to eq([approved_audience])
  end
end
