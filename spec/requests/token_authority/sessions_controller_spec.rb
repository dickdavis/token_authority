# frozen_string_literal: true

require "rails_helper"

RSpec.describe TokenAuthority::SessionsController, type: :request do
  shared_examples "requires a valid code param" do
    context "when the authorization grant is not found" do
      let(:code) { "foobar" }

      it "responds with HTTP status bad request and error invalid_grant as JSON" do
        call_endpoint
        aggregate_failures do
          expect(response).to have_http_status(:bad_request)
          expect(response.parsed_body).to eq({"error" => "invalid_grant"})
        end
      end

      it "emits token exchange failed event" do
        expect { call_endpoint }
          .to emit_event("token_authority.token.exchange.failed")
          .with_payload(error_type: "invalid_grant")
      end
    end

    context "when the authorization grant has already been redeemed" do
      let(:token_authority_authorization_grant) { create(:token_authority_authorization_grant, user:, redeemed: true) }

      it "responds with HTTP status bad request and error invalid_grant as JSON" do
        call_endpoint
        aggregate_failures do
          expect(response).to have_http_status(:bad_request)
          expect(response.parsed_body).to eq({"error" => "invalid_grant"})
        end
      end

      it "emits token exchange failed event" do
        expect { call_endpoint }
          .to emit_event("token_authority.token.exchange.failed")
          .with_payload(error_type: "invalid_grant")
      end
    end
  end

  shared_examples "requires a valid client_id param" do
    let(:client_id) { nil }

    it "returns HTTP status unauthorized and access denied message" do
      call_endpoint
      aggregate_failures do
        expect(response).to have_http_status(:unauthorized)
        expect(response.body.chomp).to eq("HTTP Basic: Access denied.")
      end
    end
  end

  shared_examples "does not require a valid client_id param" do
    let(:client_id) { nil }

    it "does not return HTTP status unauthorized and access denied message" do
      call_endpoint
      aggregate_failures do
        expect(response).not_to have_http_status(:unauthorized)
        expect(response.body.chomp).not_to eq("HTTP Basic: Access denied.")
      end
    end
  end

  shared_examples "generates an OAuth session" do
    context "when all params are valid" do
      it "creates an OAuth session and serializes the token data" do
        Timecop.freeze(Time.zone.now) do
          aggregate_failures do
            expect { call_endpoint }.to change(TokenAuthority::Session, :count).by(1)
            expect(response).to have_http_status(:ok)
            body = response.parsed_body
            expect(body["access_token"]).to match(/\A[a-zA-Z0-9\-_]+\.[a-zA-Z0-9\-_]+\.[a-zA-Z0-9\-_]+\z/)
            expect(body["refresh_token"]).to match(/\A[a-zA-Z0-9\-_]+\.[a-zA-Z0-9\-_]+\.[a-zA-Z0-9\-_]+\z/)
            expect(body["token_type"]).to eq("bearer")
            expect(body["expires_in"]).to eq(5.minutes.from_now.to_i)
          end
        end
      end

      context "when oauth token creation raises the server error" do
        it "responds with HTTP status internal_server_error and error server_error as JSON" do
          allow_any_instance_of(TokenAuthority::AuthorizationGrant).to receive(:redeem).and_raise(TokenAuthority::ServerError, "foobar")
          allow_any_instance_of(TokenAuthority::Session).to receive(:refresh).and_raise(TokenAuthority::ServerError, "foobar")
          call_endpoint
          aggregate_failures do
            expect(response).to have_http_status(:internal_server_error)
            expect(response.parsed_body).to eq({"error" => "server_error"})
          end
        end
      end
    end
  end

  shared_examples "emits token exchange events" do
    it "emits token.exchange.requested and token.exchange.completed events" do
      expect { call_endpoint }.to emit_events(
        "token_authority.token.exchange.requested",
        "token_authority.token.exchange.completed"
      )
    end
  end

  shared_examples "emits token refresh events" do
    it "emits token.refresh.requested and token.refresh.completed events" do
      expect { call_endpoint }.to emit_events(
        "token_authority.token.refresh.requested",
        "token_authority.token.refresh.completed"
      )
    end
  end

  shared_examples "emits token revocation events" do
    it "emits token.revocation.requested and token.revocation.completed events" do
      expect { call_endpoint }.to emit_events(
        "token_authority.token.revocation.requested",
        "token_authority.token.revocation.completed"
      )
    end
  end

  shared_examples "requires a valid redirect_uri param" do
    context "when the params do not include a redirect_uri" do
      let(:redirect_uri) { nil }

      it "does not respond with HTTP status bad request and error invalid_request as JSON" do
        call_endpoint
        aggregate_failures do
          expect(response).to have_http_status(:bad_request)
          expect(response.parsed_body).to eq({"error" => "invalid_request"})
        end
      end
    end

    context "when the params include an invalid redirect_uri" do
      let(:redirect_uri) { "https://invalid.com" }

      it "responds with HTTP status bad request and error invalid_request as JSON" do
        call_endpoint
        aggregate_failures do
          expect(response).to have_http_status(:bad_request)
          expect(response.parsed_body).to eq({"error" => "invalid_request"})
        end
      end
    end

    context "when the params include a valid redirect_uri" do
      let(:redirect_uri) { token_authority_client.primary_redirect_uri }

      it "does not respond with HTTP status bad request and error invalid_request as JSON" do
        call_endpoint
        aggregate_failures do
          expect(response).not_to have_http_status(:bad_request)
          expect(response.parsed_body).not_to eq({"error" => "invalid_request"})
        end
      end
    end
  end

  shared_examples "does not require a valid redirect_uri param" do
    context "when the params do not include a redirect_uri" do
      let(:redirect_uri) { nil }

      it "does not respond with HTTP status bad request and error invalid_request as JSON" do
        call_endpoint
        aggregate_failures do
          expect(response).not_to have_http_status(:bad_request)
          expect(response.parsed_body).not_to eq({"error" => "invalid_request"})
        end
      end
    end

    context "when the params include a redirect_uri" do
      let(:redirect_uri) { "https://example.com" }

      it "does not respond with HTTP status bad request and error invalid_request as JSON" do
        call_endpoint
        aggregate_failures do
          expect(response).not_to have_http_status(:bad_request)
          expect(response.parsed_body).not_to eq({"error" => "invalid_request"})
        end
      end
    end
  end

  shared_examples "requires PKCE" do
    let(:code_verifier) { nil }

    context "when code_verifier param is missing" do
      it "responds with HTTP status bad request and error invalid_grant as JSON" do
        call_endpoint
        aggregate_failures do
          expect(response).to have_http_status(:bad_request)
          expect(response.parsed_body).to eq({"error" => "invalid_request"})
        end
      end
    end
  end

  shared_examples "does not require PKCE" do
    context "when code verifier is not provided" do
      let(:code_verifier) { nil }

      it "creates an OAuth session and serializes the token data" do
        Timecop.freeze(Time.zone.now) do
          aggregate_failures do
            expect { call_endpoint }.to change(TokenAuthority::Session, :count).by(1)
            expect(response).to have_http_status(:ok)
            body = response.parsed_body
            expect(body["access_token"]).to match(/\A[a-zA-Z0-9\-_]+\.[a-zA-Z0-9\-_]+\.[a-zA-Z0-9\-_]+\z/)
            expect(body["refresh_token"]).to match(/\A[a-zA-Z0-9\-_]+\.[a-zA-Z0-9\-_]+\.[a-zA-Z0-9\-_]+\z/)
            expect(body["token_type"]).to eq("bearer")
            expect(body["expires_in"]).to eq(5.minutes.from_now.to_i)
          end
        end
      end
    end
  end

  shared_examples "implements PKCE" do
    context "when code_verifier is valid" do
      let(:code_verifier) { "code_verifier" }

      context "when all other params are valid" do
        it "creates an OAuth session and serializes the token data" do
          Timecop.freeze(Time.zone.now) do
            aggregate_failures do
              expect { call_endpoint }.to change(TokenAuthority::Session, :count).by(1)
              expect(response).to have_http_status(:ok)
              body = response.parsed_body
              expect(body["access_token"]).to match(/\A[a-zA-Z0-9\-_]+\.[a-zA-Z0-9\-_]+\.[a-zA-Z0-9\-_]+\z/)
              expect(body["refresh_token"]).to match(/\A[a-zA-Z0-9\-_]+\.[a-zA-Z0-9\-_]+\.[a-zA-Z0-9\-_]+\z/)
              expect(body["token_type"]).to eq("bearer")
              expect(body["expires_in"]).to eq(5.minutes.from_now.to_i)
            end
          end
        end
      end
    end

    context "when code_verifier is invalid" do
      let(:code_verifier) { "foobar" }

      it "responds with HTTP status bad request and error invalid_grant as JSON" do
        call_endpoint
        aggregate_failures do
          expect(response).to have_http_status(:bad_request)
          expect(response.parsed_body).to eq({"error" => "invalid_request"})
        end
      end
    end
  end

  shared_examples "enforces the grant selection" do
    before do
      allow(TokenAuthority.config).to receive(:token_issuer_url).and_return(TokenAuthority.config.issuer_url)
      entries = configured_resources.map.with_index do |(uri, name), index|
        [:"api#{index}", {resource: uri, resource_name: name}]
      end
      allow(TokenAuthority.config).to receive(:resources).and_return(entries.to_h)
    end

    context "with no granted resources" do
      let(:granted_resources) { [] }

      it "rejects omission instead of choosing an API from multiple resources" do
        call_endpoint
        expect(response).to have_http_status(:bad_request)
        expect(response.parsed_body).to eq("error" => "invalid_target")
      end

      context "with a requested resource" do
        let(:resource) { "https://api1.example.com" }

        it "rejects a configured API that was not granted" do
          call_endpoint
          expect(response).to have_http_status(:bad_request)
          expect(response.parsed_body).to eq("error" => "invalid_target")
        end
      end

      context "with one registered resource" do
        let(:configured_resources) { {"https://api1.example.com" => "API 1"} }

        context "when the default audience identifies the registered API" do
          let(:default_audience) { "https://api1.example.com/" }

          before { allow(TokenAuthority.config).to receive(:token_audience_url).and_return(default_audience) }

          it "issues a token for the default audience without adding scopes" do
            call_endpoint
            expect(response).to have_http_status(:ok)
            access = TokenAuthority::JsonWebToken.decode(response.parsed_body.fetch("access_token"))
            expect(access[:aud]).to eq("https://api1.example.com")
            expect(access).not_to have_key(:scope)
          end
        end

        context "when the default audience identifies a different API" do
          before do
            allow(TokenAuthority.config).to receive(:token_audience_url).and_return("https://other.example.com")
          end

          it "rejects the request rather than issuing a token for the conflicting audience" do
            call_endpoint
            expect(response).to have_http_status(:bad_request)
            expect(response.parsed_body).to eq("error" => "invalid_target")
          end
        end
      end
    end

    context "with a requested scope and no granted scopes" do
      let(:scope) { "read" }

      it "rejects a configured scope that was not granted" do
        call_endpoint
        expect(response).to have_http_status(:bad_request)
        expect(response.parsed_body).to eq("error" => "invalid_scope")
      end
    end
  end

  describe 'POST /token (grant_type="authorization_code")' do
    let_it_be(:user) { create(:user) }

    let(:params) { {client_id:, code:, code_verifier:, grant_type:, redirect_uri:, resource:, scope:}.compact }
    let(:resource) { nil }
    let(:scope) { nil }
    let(:grant_type) { "authorization_code" }
    let(:code) { token_authority_authorization_grant.public_id }

    context "when the client type is public" do
      subject(:call_endpoint) { post token_authority.create_session_path, params: }

      let_it_be(:token_authority_client) { create(:token_authority_client, client_type: "public") }
      let_it_be(:token_authority_authorization_grant) { create(:token_authority_authorization_grant, user:, token_authority_client:) }

      let(:client_id) { token_authority_client.public_id }
      let(:code_verifier) { "code_verifier" }
      let(:redirect_uri) { token_authority_client.primary_redirect_uri }

      it_behaves_like "requires a valid code param"
      it_behaves_like "requires a valid client_id param"
      it_behaves_like "requires a valid redirect_uri param"
      it_behaves_like "generates an OAuth session"
      it_behaves_like "emits token exchange events"
      it_behaves_like "implements PKCE"
      it_behaves_like "requires PKCE"

      context "with RFC 8707 resource indicators" do
        let(:rfc8707_authorization_grant) do
          create(:token_authority_authorization_grant, user:, token_authority_client:, resources: granted_resources)
        end
        let(:code) { rfc8707_authorization_grant.public_id }
        let(:granted_resources) { ["https://api1.example.com", "https://api2.example.com"] }
        let(:configured_resources) do
          {
            "https://api.example.com" => "Main API",
            "https://api1.example.com" => "API 1",
            "https://api2.example.com" => "API 2",
            "https://api3.example.com" => "API 3"
          }
        end

        before do
          allow(TokenAuthority.config).to receive(:resource_registry).and_return(configured_resources)
          allow(TokenAuthority.config).to receive(:resources_enabled?).and_return(true)
          allow(TokenAuthority.config).to receive(:scopes).and_return({"read" => "Read", "write" => "Write"})
        end

        context "when no resource parameter is provided at token exchange" do
          it "targets the granted APIs with the access token and the issuer with the refresh token" do
            call_endpoint
            expect(response).to have_http_status(:ok)
            access = TokenAuthority::JsonWebToken.decode(response.parsed_body.fetch("access_token"))
            refresh = TokenAuthority::JsonWebToken.decode(response.parsed_body.fetch("refresh_token"))
            expect(access[:aud]).to match_array(granted_resources)
            expect(refresh[:aud]).to eq(TokenAuthority.config.issuer_url)
          end
        end

        context "when requesting a subset of granted resources (downscoping)" do
          let(:resource) { ["https://api1.example.com"] }

          it "uses the requested resources in the access token aud claim" do
            call_endpoint
            expect(response).to have_http_status(:ok)
            access_token = response.parsed_body["access_token"]
            decoded = TokenAuthority::JsonWebToken.decode(access_token)
            expect(decoded[:aud]).to eq("https://api1.example.com")
          end
        end

        context "when requesting resources not in the granted set" do
          let(:resource) { ["https://api3.example.com"] }

          it "returns invalid_target error" do
            call_endpoint
            aggregate_failures do
              expect(response).to have_http_status(:bad_request)
              expect(response.parsed_body["error"]).to eq("invalid_target")
            end
          end
        end

        it_behaves_like "enforces the grant selection"

        context "when narrowing the grant at exchange and refresh" do
          let(:resource) { granted_resources.first }
          let(:scope) { "read" }
          let(:api_audience) { "#{granted_resources.first}/" }
          let(:files_audience) { "#{granted_resources.last}/" }

          before do
            allow(TokenAuthority.config).to receive(:token_issuer_url).and_return(TokenAuthority.config.issuer_url)
            allow(TokenAuthority.config).to receive(:resources).and_return({
              api: {resource: api_audience}, files: {resource: files_audience}
            })
          end

          it "issues configured URI spellings and retains the full grant across rotation" do
            rfc8707_authorization_grant.update!(scopes: %w[read write])
            call_endpoint
            expect(response).to have_http_status(:ok)
            first_refresh = response.parsed_body.fetch("refresh_token")
            access = TokenAuthority::JsonWebToken.decode(response.parsed_body.fetch("access_token"))
            expect(access).to include(aud: api_audience, scope: "read")
            expect(TokenAuthority::JsonWebToken.decode(first_refresh)[:scope]).to eq("read write")

            post token_authority.refresh_session_path, params: {
              client_id:, grant_type: "refresh_token", refresh_token: first_refresh,
              resource: granted_resources.last, scope: "write"
            }
            expect(response).to have_http_status(:ok)
            rotated = response.parsed_body.fetch("refresh_token")
            access = TokenAuthority::JsonWebToken.decode(response.parsed_body.fetch("access_token"))
            expect(access).to include(aud: files_audience, scope: "write")
            expect(TokenAuthority::JsonWebToken.decode(rotated)[:scope]).to eq("read write")

            post token_authority.refresh_session_path, params: {client_id:, grant_type: "refresh_token", refresh_token: rotated}
            expect(response).to have_http_status(:ok)
            access = TokenAuthority::JsonWebToken.decode(response.parsed_body.fetch("access_token"))
            expect(access).to include(aud: [api_audience, files_audience], scope: "read write")
          end
        end

        context "when a single resource is used" do
          let(:granted_resources) { ["https://api.example.com"] }

          it "sets aud as a single string instead of array" do
            call_endpoint
            expect(response).to have_http_status(:ok)
            access_token = response.parsed_body["access_token"]
            decoded = TokenAuthority::JsonWebToken.decode(access_token)
            expect(decoded[:aud]).to eq("https://api.example.com")
          end
        end
      end
    end

    context "when the client type is confidential" do
      let_it_be(:token_authority_client) { create(:token_authority_client, client_type: "confidential") }
      let_it_be(:token_authority_authorization_grant) { create(:token_authority_authorization_grant, user:, token_authority_client:) }

      let(:client_id) { nil }
      let(:code_verifier) { nil }
      let(:redirect_uri) { nil }

      include_context "with an authenticated client", :post, :token_authority_create_session_path

      it_behaves_like "an endpoint that requires client authentication"
      it_behaves_like "an endpoint that supports client_secret_post authentication"
      it_behaves_like "requires a valid code param"

      context "when client did not use additional security challenges for authorize request" do
        before_all do
          token_authority_authorization_grant.update!(
            code_challenge: nil,
            code_challenge_method: nil,
            redirect_uri: nil
          )
        end

        it_behaves_like "does not require a valid client_id param"
        it_behaves_like "does not require PKCE"
        it_behaves_like "generates an OAuth session"
      end

      context "when client provided a redirect_uri in authorize request" do
        before do
          token_authority_authorization_grant.reload.update!(
            code_challenge: nil,
            code_challenge_method: nil,
            redirect_uri: token_authority_client.primary_redirect_uri
          )
        end

        context "when the params do not include a redirect_uri" do
          it "responds with HTTP status bad request and error invalid_request as JSON" do
            call_endpoint
            aggregate_failures do
              expect(response).to have_http_status(:bad_request)
              expect(response.parsed_body).to eq({"error" => "invalid_request"})
            end
          end
        end

        context "when the params include an invalid redirect_uri" do
          let(:redirect_uri) { "https://invalid.com" }

          it "responds with HTTP status bad request and error invalid_request as JSON" do
            call_endpoint
            aggregate_failures do
              expect(response).to have_http_status(:bad_request)
              expect(response.parsed_body).to eq({"error" => "invalid_request"})
            end
          end
        end

        context "when the params include a valid redirect_uri" do
          let(:redirect_uri) { token_authority_client.primary_redirect_uri }

          it_behaves_like "generates an OAuth session"

          it "does not respond with HTTP status bad request and error invalid_request as JSON" do
            call_endpoint
            aggregate_failures do
              expect(response).not_to have_http_status(:bad_request)
              expect(response.parsed_body).not_to eq({"error" => "invalid_request"})
            end
          end
        end
      end

      context "when client secured authorize request with PKCE" do
        before_all do
          token_authority_authorization_grant.update!(
            redirect_uri: nil
          )
        end

        let(:code_verifier) { "code_verifier" }

        it_behaves_like "implements PKCE"
        it_behaves_like "generates an OAuth session"
      end
    end
  end

  describe 'POST /token (grant_type="refresh_token")' do
    let_it_be(:user) { create(:user) }

    let(:params) { {client_id:, grant_type:, refresh_token:, resource:, scope:}.compact }
    let(:resource) { nil }
    let(:scope) { nil }
    let(:grant_type) { "refresh_token" }
    let(:refresh_token) { TokenAuthority::JsonWebToken.encode(attributes_for(:token_authority_refresh_token, token_authority_session:)) }
    let!(:token_authority_session) { create(:token_authority_session, token_authority_authorization_grant:) }

    shared_examples "requires a valid refresh_token param" do
      let(:refresh_token) { "foobar" }

      it "responds with HTTP status bad request and error unsupported_grant_type as JSON" do
        call_endpoint
        aggregate_failures do
          expect(response).to have_http_status(:bad_request)
          expect(response.parsed_body).to eq({"error" => "invalid_request"})
        end
      end
    end

    shared_examples "does not refresh a revoked session" do
      let(:token_authority_session) { create(:token_authority_session, token_authority_authorization_grant:, status: "revoked") }

      it "responds with HTTP status bad request and error invalid_request as JSON" do
        call_endpoint
        aggregate_failures do
          expect(response).to have_http_status(:bad_request)
          expect(response.parsed_body).to eq({"error" => "invalid_request"})
        end
      end

      it "logs the refresh replay attack details" do
        logger_spy = instance_spy(ActiveSupport::Logger)
        allow(Rails).to receive(:logger).and_return(logger_spy)
        call_endpoint
        expect(logger_spy)
          .to have_received(:warn)
          .with(
            I18n.t(
              "token_authority.errors.revoked_session",
              client_id: token_authority_authorization_grant.token_authority_client.public_id,
              refreshed_session_id: token_authority_session.id,
              revoked_session_id: token_authority_session.id,
              user_id: user.id
            )
          )
      end

      it "emits token theft detected event" do
        expect { call_endpoint }
          .to emit_event("token_authority.security.token.theft_detected")
          .with_payload(
            client_id: token_authority_authorization_grant.token_authority_client.public_id
          )
      end
    end

    shared_examples "does not refresh an already refreshed session" do
      let(:token_authority_session) { create(:token_authority_session, token_authority_authorization_grant:, status: "refreshed") }

      it "responds with HTTP status bad request and error invalid_request as JSON" do
        call_endpoint
        aggregate_failures do
          expect(response).to have_http_status(:bad_request)
          expect(response.parsed_body).to eq({"error" => "invalid_request"})
        end
      end

      it "logs the refresh replay attack details" do
        active_token_authority_session = create(:token_authority_session, token_authority_authorization_grant:)
        logger_spy = instance_spy(ActiveSupport::Logger)
        allow(Rails).to receive(:logger).and_return(logger_spy)
        call_endpoint
        expect(logger_spy)
          .to have_received(:warn)
          .with(
            I18n.t(
              "token_authority.errors.revoked_session",
              client_id: token_authority_authorization_grant.token_authority_client.public_id,
              refreshed_session_id: token_authority_session.id,
              revoked_session_id: active_token_authority_session.id,
              user_id: user.id
            )
          )
      end

      it "emits token theft detected event" do
        create(:token_authority_session, token_authority_authorization_grant:) # active session
        expect { call_endpoint }
          .to emit_event("token_authority.security.token.theft_detected")
          .with_payload(
            client_id: token_authority_authorization_grant.token_authority_client.public_id
          )
      end
    end

    context "when the client type is public" do
      subject(:call_endpoint) { post token_authority.refresh_session_path, params: }

      let_it_be(:token_authority_client) { create(:token_authority_client, client_type: "public") }
      let_it_be(:token_authority_authorization_grant) { create(:token_authority_authorization_grant, user:, token_authority_client:) }

      let(:client_id) { token_authority_client.public_id }

      it_behaves_like "requires a valid client_id param"
      it_behaves_like "generates an OAuth session"
      it_behaves_like "emits token refresh events"
      it_behaves_like "requires a valid refresh_token param"
      it_behaves_like "does not refresh a revoked session"
      it_behaves_like "does not refresh an already refreshed session"

      context "with refresh-token audiences" do
        let(:issuer) { TokenAuthority.config.issuer_url }
        let(:refresh_token) do
          claims = attributes_for(:token_authority_refresh_token, token_authority_session:, aud: audience)
          TokenAuthority::JsonWebToken.encode(claims.compact)
        end

        shared_examples "accepts the refresh-token audience" do
          it "rotates to a refresh token with the issuer as its audience" do
            call_endpoint
            expect(response).to have_http_status(:ok)
            rotated = TokenAuthority::JsonWebToken.decode(response.parsed_body.fetch("refresh_token"))
            expect(rotated[:aud]).to eq(issuer)
          end
        end

        shared_examples "rejects the refresh-token audience" do
          it "rejects the refresh request with invalid_grant" do
            call_endpoint
            expect(response).to have_http_status(:bad_request)
            expect(response.parsed_body).to eq("error" => "invalid_grant")
          end
        end

        context "with the issuer as a string" do
          let(:audience) { issuer }

          it_behaves_like "accepts the refresh-token audience"
        end

        context "with the issuer in an array" do
          let(:audience) { ["https://other.example.com", issuer] }

          it_behaves_like "accepts the refresh-token audience"
        end

        context "with a legacy API audience" do
          let(:audience) { TokenAuthority.config.audience_url }

          it_behaves_like "rejects the refresh-token audience"
        end

        context "with an audience that extends the issuer URL" do
          let(:audience) { "#{issuer}/other" }

          it_behaves_like "rejects the refresh-token audience"
        end

        context "with a case variant of the issuer" do
          let(:audience) { issuer.upcase }

          it_behaves_like "rejects the refresh-token audience"
        end

        context "with an array without the issuer" do
          let(:audience) { ["https://other.example.com"] }

          it_behaves_like "rejects the refresh-token audience"
        end

        context "without an audience" do
          let(:audience) { nil }

          it_behaves_like "rejects the refresh-token audience"
        end

        context "with an empty audience string" do
          let(:audience) { "" }

          it_behaves_like "rejects the refresh-token audience"
        end

        context "with an empty audience array" do
          let(:audience) { [] }

          it_behaves_like "rejects the refresh-token audience"
        end

        context "with a non-string audience" do
          let(:audience) { 42 }

          it_behaves_like "rejects the refresh-token audience"
        end

        context "with a non-string array member" do
          let(:audience) { [issuer, 42] }

          it_behaves_like "rejects the refresh-token audience"
        end

        context "with an empty array member" do
          let(:audience) { [issuer, ""] }

          it_behaves_like "rejects the refresh-token audience"
        end
      end

      context "when the access token was used after expiration (normal OAuth flow)" do
        before do
          # Simulate access token validation after expiration - should NOT change session status
          expired_access_token = build(:token_authority_access_token,
            token_authority_session: token_authority_session,
            exp: 1.minute.ago.to_i)
          expired_access_token.valid?
        end

        it "successfully refreshes the session" do
          call_endpoint
          aggregate_failures do
            expect(response).to have_http_status(:ok)
            expect(token_authority_session.reload).to be_refreshed_status
          end
        end
      end

      context "with RFC 8707 resource indicators" do
        let(:rfc8707_authorization_grant) do
          create(:token_authority_authorization_grant, user:, token_authority_client:, resources: granted_resources)
        end
        let(:rfc8707_session) { create(:token_authority_session, token_authority_authorization_grant: rfc8707_authorization_grant) }
        let(:refresh_token) { TokenAuthority::JsonWebToken.encode(attributes_for(:token_authority_refresh_token, token_authority_session: rfc8707_session)) }
        let(:granted_resources) { ["https://api1.example.com", "https://api2.example.com"] }
        let(:configured_resources) do
          {
            "https://api1.example.com" => "API 1",
            "https://api2.example.com" => "API 2",
            "https://api3.example.com" => "API 3"
          }
        end

        before do
          allow(TokenAuthority.config).to receive(:resource_registry).and_return(configured_resources)
          allow(TokenAuthority.config).to receive(:resources_enabled?).and_return(true)
          allow(TokenAuthority.config).to receive(:scopes).and_return({"read" => "Read", "write" => "Write"})
        end

        it_behaves_like "enforces the grant selection"

        context "when no resource parameter is provided at refresh" do
          it "uses the granted resources in the new access token aud claim" do
            call_endpoint
            expect(response).to have_http_status(:ok)
            access_token = response.parsed_body["access_token"]
            decoded = TokenAuthority::JsonWebToken.decode(access_token)
            expect(decoded[:aud]).to match_array(granted_resources)
          end
        end

        context "when requesting a subset of granted resources (downscoping)" do
          let(:resource) { ["https://api1.example.com"] }

          it "uses the requested resources in the new access token aud claim" do
            call_endpoint
            expect(response).to have_http_status(:ok)
            access_token = response.parsed_body["access_token"]
            decoded = TokenAuthority::JsonWebToken.decode(access_token)
            expect(decoded[:aud]).to eq("https://api1.example.com")
          end
        end

        context "when requesting resources not in the granted set" do
          let(:resource) { ["https://api3.example.com"] }

          it "returns invalid_target error" do
            call_endpoint
            aggregate_failures do
              expect(response).to have_http_status(:bad_request)
              expect(response.parsed_body["error"]).to eq("invalid_target")
            end
          end
        end

        context "when RFC 8707 is disabled (no resources configured)" do
          before do
            allow(TokenAuthority.config).to receive(:resource_registry).and_return({})
            allow(TokenAuthority.config).to receive(:resources_enabled?).and_return(false)
          end

          context "when no resource is provided" do
            let(:resource) { nil }

            it "proceeds without resource validation" do
              call_endpoint
              expect(response).to have_http_status(:ok)
            end
          end

          context "when a resource is provided" do
            let(:resource) { ["https://api3.example.com"] }

            it "returns invalid_target error" do
              call_endpoint
              aggregate_failures do
                expect(response).to have_http_status(:bad_request)
                expect(response.parsed_body["error"]).to eq("invalid_target")
              end
            end
          end
        end
      end
    end

    context "when the client type is confidential" do
      let_it_be(:token_authority_client) { create(:token_authority_client, client_type: "confidential") }
      let_it_be(:token_authority_authorization_grant) { create(:token_authority_authorization_grant, user:, token_authority_client:) }

      let(:client_id) { nil }

      include_context "with an authenticated client", :post, :token_authority_refresh_session_path

      it_behaves_like "an endpoint that requires client authentication"
      it_behaves_like "an endpoint that supports client_secret_post authentication"
      it_behaves_like "does not require a valid client_id param"
      it_behaves_like "generates an OAuth session"
      it_behaves_like "requires a valid refresh_token param"
      it_behaves_like "does not refresh a revoked session"
      it_behaves_like "does not refresh an already refreshed session"
    end

    context "when using a URL-based client" do
      subject(:call_endpoint) { post token_authority.refresh_session_path, params: }

      let(:client_id_url) { "https://example.com/oauth-client" }
      let(:metadata) do
        {
          "client_id" => client_id_url,
          "client_name" => "Example Client",
          "redirect_uris" => ["https://example.com/callback"]
        }
      end
      let(:token_authority_authorization_grant) do
        create(:token_authority_authorization_grant, user:, token_authority_client: nil, client_id_url: client_id_url)
      end
      let(:client_id) { client_id_url }

      before do
        allow(TokenAuthority::ClientIdResolver).to receive(:resolve)
          .with(client_id_url)
          .and_return(TokenAuthority::ClientMetadataDocument.new(metadata))
      end

      it_behaves_like "generates an OAuth session"
      it_behaves_like "requires a valid refresh_token param"
    end
  end

  describe "POST /token (grant_type={ NOT `authorization_code` or `refresh_token` })" do
    let_it_be(:user) { create(:user) }

    let(:params) { {code:, code_verifier:, grant_type:}.compact }
    let(:grant_type) { "foobar" }
    let(:code_verifier) { "code_verifier" }
    let(:code) { token_authority_authorization_grant.public_id }

    context "when the client type is public" do
      subject(:call_endpoint) { post token_authority.create_session_path, params: }

      let_it_be(:token_authority_client) { create(:token_authority_client, client_type: "public") }
      let_it_be(:token_authority_authorization_grant) { create(:token_authority_authorization_grant, user:, token_authority_client:) }

      let(:client_id) { token_authority_client.public_id }

      it "responds with HTTP status bad request and error unsupported_grant_type as JSON" do
        call_endpoint
        aggregate_failures do
          expect(response).to have_http_status(:bad_request)
          expect(response.parsed_body).to eq({"error" => "unsupported_grant_type"})
        end
      end
    end

    context "when the client type is confidential" do
      let_it_be(:token_authority_client) { create(:token_authority_client, client_type: "confidential") }
      let_it_be(:token_authority_authorization_grant) { create(:token_authority_authorization_grant, user:, token_authority_client:) }

      let(:client_id) { nil }

      include_context "with an authenticated client", :post, :token_authority_create_session_path

      it "responds with HTTP status bad request and error unsupported_grant_type as JSON" do
        call_endpoint
        aggregate_failures do
          expect(response).to have_http_status(:bad_request)
          expect(response.parsed_body).to eq({"error" => "unsupported_grant_type"})
        end
      end
    end
  end

  describe "POST /revoke (token_type_hint={ NOT `access_token` or `refresh_token` })" do
    let_it_be(:user) { create(:user) }

    let(:params) { {token:, token_type_hint: "foobar", client_id:}.compact }
    let(:token) { TokenAuthority::JsonWebToken.encode(attributes_for(:token_authority_access_token, token_authority_session:)) }
    let(:token_authority_session) { create(:token_authority_session, token_authority_authorization_grant:) }

    context "when the client type is public" do
      subject(:call_endpoint) { post token_authority.revoke_path, params: }

      let_it_be(:token_authority_client) { create(:token_authority_client, client_type: "public") }
      let_it_be(:token_authority_authorization_grant) { create(:token_authority_authorization_grant, user:, token_authority_client:, redeemed: true) }

      let(:client_id) { token_authority_client.public_id }

      it_behaves_like "emits token revocation events"

      it "invokes the domain logic for revocation via generic lookup" do
        allow(TokenAuthority::Session).to receive(:revoke_for_token).and_return(true)
        call_endpoint
        expect(TokenAuthority::Session).to have_received(:revoke_for_token)
      end

      it "responds with HTTP status ok" do
        call_endpoint
        expect(response).to have_http_status(:ok)
      end
    end

    context "when the client type is confidential" do
      let_it_be(:token_authority_client) { create(:token_authority_client, client_type: "confidential") }
      let_it_be(:token_authority_authorization_grant) { create(:token_authority_authorization_grant, user:, token_authority_client:, redeemed: true) }

      let(:client_id) { nil }

      include_context "with an authenticated client", :post, :token_authority_revoke_path

      it_behaves_like "an endpoint that requires client authentication"
      it_behaves_like "an endpoint that supports client_secret_post authentication"
      it_behaves_like "emits token revocation events"

      it "invokes the domain logic for revocation via generic lookup" do
        allow(TokenAuthority::Session).to receive(:revoke_for_token).and_return(true)
        call_endpoint
        expect(TokenAuthority::Session).to have_received(:revoke_for_token)
      end

      it "responds with HTTP status ok" do
        call_endpoint
        expect(response).to have_http_status(:ok)
      end
    end
  end

  describe "POST /revoke (token_type_hint=access_token)" do
    let_it_be(:user) { create(:user) }

    let(:params) { {token:, token_type_hint: "access_token", client_id:}.compact }
    let(:token) { TokenAuthority::JsonWebToken.encode(attributes_for(:token_authority_access_token, token_authority_session:)) }
    let(:token_authority_session) { create(:token_authority_session, token_authority_authorization_grant:) }

    context "when the client type is public" do
      subject(:call_endpoint) { post token_authority.revoke_access_token_path, params: }

      let_it_be(:token_authority_client) { create(:token_authority_client, client_type: "public") }
      let_it_be(:token_authority_authorization_grant) { create(:token_authority_authorization_grant, user:, token_authority_client:, redeemed: true) }

      let(:client_id) { token_authority_client.public_id }

      it_behaves_like "emits token revocation events"

      it "invokes the domain logic for revocation via access token lookup" do
        allow(TokenAuthority::Session).to receive(:revoke_for_access_token).and_return(true)
        call_endpoint
        expect(TokenAuthority::Session).to have_received(:revoke_for_access_token)
      end

      it "responds with HTTP status ok" do
        call_endpoint
        expect(response).to have_http_status(:ok)
      end
    end

    context "when the client type is confidential" do
      let_it_be(:token_authority_client) { create(:token_authority_client, client_type: "confidential") }
      let_it_be(:token_authority_authorization_grant) { create(:token_authority_authorization_grant, user:, redeemed: true) }

      let(:client_id) { nil }

      include_context "with an authenticated client", :post, :token_authority_revoke_access_token_path

      it_behaves_like "an endpoint that requires client authentication"
      it_behaves_like "an endpoint that supports client_secret_post authentication"
      it_behaves_like "emits token revocation events"

      it "invokes the domain logic for revocation via access token lookup" do
        allow(TokenAuthority::Session).to receive(:revoke_for_access_token).and_return(true)
        call_endpoint
        expect(TokenAuthority::Session).to have_received(:revoke_for_access_token)
      end

      it "responds with HTTP status ok" do
        call_endpoint
        expect(response).to have_http_status(:ok)
      end
    end
  end

  describe "POST /revoke (token_type_hint=refresh_token})" do
    let_it_be(:user) { create(:user) }

    let(:params) { {token:, token_type_hint: "refresh_token", client_id:}.compact }
    let(:token) { TokenAuthority::JsonWebToken.encode(attributes_for(:token_authority_refresh_token, token_authority_session:)) }
    let(:token_authority_session) { create(:token_authority_session, token_authority_authorization_grant:) }

    context "when the client type is public" do
      subject(:call_endpoint) { post token_authority.revoke_refresh_token_path, params: }

      let_it_be(:token_authority_client) { create(:token_authority_client, client_type: "public") }
      let_it_be(:token_authority_authorization_grant) { create(:token_authority_authorization_grant, user:, token_authority_client:, redeemed: true) }

      let(:client_id) { token_authority_client.public_id }

      it_behaves_like "emits token revocation events"

      it "invokes the domain logic for revocation via refresh token lookup" do
        allow(TokenAuthority::Session).to receive(:revoke_for_refresh_token).and_return(true)
        call_endpoint
        expect(TokenAuthority::Session).to have_received(:revoke_for_refresh_token)
      end

      it "responds with HTTP status ok" do
        call_endpoint
        expect(response).to have_http_status(:ok)
      end
    end

    context "when the client type is confidential" do
      let_it_be(:token_authority_client) { create(:token_authority_client, client_type: "confidential") }
      let_it_be(:token_authority_authorization_grant) { create(:token_authority_authorization_grant, user:, redeemed: true) }

      let(:client_id) { nil }

      include_context "with an authenticated client", :post, :token_authority_revoke_refresh_token_path

      it_behaves_like "an endpoint that requires client authentication"
      it_behaves_like "an endpoint that supports client_secret_post authentication"
      it_behaves_like "emits token revocation events"

      it "invokes the domain logic for revocation via refresh token lookup" do
        allow(TokenAuthority::Session).to receive(:revoke_for_refresh_token).and_return(true)
        call_endpoint
        expect(TokenAuthority::Session).to have_received(:revoke_for_refresh_token)
      end

      it "responds with HTTP status ok" do
        call_endpoint
        expect(response).to have_http_status(:ok)
      end
    end
  end

  private

  def token_authority_create_session_path
    token_authority.create_session_path
  end

  def token_authority_refresh_session_path
    token_authority.refresh_session_path
  end

  def token_authority_revoke_path
    token_authority.revoke_path
  end

  def token_authority_revoke_access_token_path
    token_authority.revoke_access_token_path
  end

  def token_authority_revoke_refresh_token_path
    token_authority.revoke_refresh_token_path
  end
end
