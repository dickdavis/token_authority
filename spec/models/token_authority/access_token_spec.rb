# frozen_string_literal: true

require "rails_helper"

RSpec.describe TokenAuthority::AccessToken, type: :model do
  subject(:model) { build(:token_authority_access_token, token_authority_session:) }

  let_it_be(:user) { create(:user) }
  let_it_be(:token_authority_authorization_grant) { create(:token_authority_authorization_grant, user:) }
  let(:token_authority_session) { create(:token_authority_session, token_authority_authorization_grant:) }

  it_behaves_like "a model that validates token claims", revokes_on_audience_error: false

  describe "validations" do
    it { is_expected.to validate_presence_of(:sub) }

    it "adds an error if the provided `sub` claim does not map to the original authorization grant" do
      other_user = create(:user)
      model.sub = other_user.id.to_s
      model.valid?
      expect(model.errors).to include(:sub)
    end
  end

  describe "callbacks" do
    describe "#revoke_token_authority_session" do
      context "when the `sub` claim is invalid" do
        it "updates the Session status to `revoked`" do
          model.sub = ""
          expect do
            model.valid?
            token_authority_session.reload
          end.to change(token_authority_session, :status).from("created").to("revoked")
        end
      end
    end

    describe "#expire_token_authority_session" do
      context "when the `exp` claim is blank" do
        it "does NOT update the Session status to `expired`" do
          model.exp = ""
          model.valid?
          expect(token_authority_session.reload).to be_created_status
        end
      end

      context "when the `exp` claim is expired" do
        it "does NOT update the Session status to `expired`" do
          model.exp = 5.minutes.ago.to_i
          model.valid?
          expect(token_authority_session.reload).to be_created_status
        end
      end
    end
  end

  describe ".default" do
    let(:user_id) { 123 }
    let(:client_id) { "test-client-id" }
    let(:exp) { 1.hour.from_now.to_i }

    it "returns an access token with default claims" do
      access_token = described_class.default(exp:, user_id:, client_id:)
      aggregate_failures do
        expect(access_token).to be_a(described_class)
        expect(access_token.aud).to eq(TokenAuthority.config.audience_url)
        expect(access_token.exp).to eq(exp)
        expect(access_token.iat).to be_a(Integer)
        expect(access_token.iss).to eq(TokenAuthority.config.issuer_url)
        expect(access_token.jti).to match(TokenAuthority::Session::VALID_UUID_REGEX)
        expect(access_token.sub).to eq(user_id.to_s)
        expect(access_token.client_id).to eq(client_id)
      end
    end

    context "with resources parameter (RFC 8707)" do
      context "when resources is empty" do
        it "uses the configured audience URL" do
          access_token = described_class.default(exp:, user_id:, client_id:, resources: [])
          expect(access_token.aud).to eq(TokenAuthority.config.audience_url)
        end
      end

      context "when no resource can be selected implicitly" do
        before do
          allow(TokenAuthority.config).to receive(:resources).and_return({
            api: {resource: "https://api.example.com"},
            files: {resource: "https://files.example.com"}
          })
        end

        it "refuses to create a token without an audience" do
          expect { described_class.default(exp:, user_id:, client_id:) }
            .to raise_error(ArgumentError, "access token requires a nonempty audience")
        end
      end

      context "when resources has a single value" do
        it "sets aud to that single value as a string" do
          access_token = described_class.default(exp:, user_id:, client_id:, resources: ["https://api.example.com"])
          expect(access_token.aud).to eq("https://api.example.com")
        end
      end

      context "when resources has multiple values" do
        it "sets aud to the array of resources" do
          resources = ["https://api1.example.com", "https://api2.example.com"]
          access_token = described_class.default(exp:, user_id:, client_id:, resources:)
          expect(access_token.aud).to eq(resources)
        end
      end
    end

    context "with scopes parameter" do
      context "when scopes is empty" do
        it "does not set scope claim" do
          access_token = described_class.default(exp:, user_id:, client_id:, scopes: [])
          expect(access_token.scope).to be_nil
        end
      end

      context "when scopes is provided" do
        it "sets scope as space-delimited string" do
          access_token = described_class.default(exp:, user_id:, client_id:, scopes: ["read", "write"])
          expect(access_token.scope).to eq("read write")
        end
      end

      context "when scopes has a single value" do
        it "sets scope to that single value" do
          access_token = described_class.default(exp:, user_id:, client_id:, scopes: ["read"])
          expect(access_token.scope).to eq("read")
        end
      end
    end
  end

  describe ".from_token" do
    let(:token) { TokenAuthority::JsonWebToken.encode(model.to_h) }

    it "returns a model" do
      expect(described_class.from_token(token)).to be_a(described_class)
    end
  end

  describe "#to_h" do
    it "returns the model attributes" do
      expect(model.to_h).to eq(
        {
          aud: model.aud,
          exp: model.exp,
          iat: model.iat,
          iss: model.iss,
          jti: model.jti,
          sub: model.sub,
          client_id: model.client_id
        }
      )
    end

    context "when scope is present" do
      let(:model_with_scope) do
        described_class.default(
          exp: 1.hour.from_now.to_i,
          user_id: create(:user).id,
          client_id: "test-client-id",
          scopes: ["read", "write"]
        )
      end

      it "includes scope in the hash" do
        expect(model_with_scope.to_h[:scope]).to eq("read write")
      end
    end
  end

  describe "#to_encoded_token" do
    it "returns the encoded token" do
      expect(model.to_encoded_token).to eq(TokenAuthority::JsonWebToken.encode(model.to_h, model.exp))
    end
  end
end
