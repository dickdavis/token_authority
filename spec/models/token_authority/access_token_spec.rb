# frozen_string_literal: true

require "rails_helper"

RSpec.describe TokenAuthority::AccessToken, type: :model do
  subject(:model) { build(:token_authority_access_token, token_authority_session:) }

  let_it_be(:user) { create(:user) }
  let_it_be(:token_authority_authorization_grant) { create(:token_authority_authorization_grant, user:) }
  let(:token_authority_session) { create(:token_authority_session, token_authority_authorization_grant:) }

  it_behaves_like "a model that validates token claims"

  describe "audience contract" do
    let(:config) { TokenAuthority.config.dup }
    let(:uri) { "https://api.example/" }

    before do
      config.token_issuer_url = "http://localhost:3000/"
      config.resources = {api: {resource: uri}}
      config.token_audience_url = uri
      allow(TokenAuthority).to receive(:config).and_return(config)
    end

    it "keeps positional attributes ahead of keyword claims" do
      expect(described_class.new.to_h).to eq({})
      expect(described_class.new(aud: uri).to_h).to eq(aud: uri)
      expect(described_class.new({aud: uri}, sub: "ignored").to_h).to eq(aud: uri)
    end

    it "captures defaults at construction and distinguishes explicit nil" do
      claims = model.to_h.merge(aud: uri)
      encoded = TokenAuthority::JsonWebToken.encode(claims)
      tokens = [described_class.new(claims), described_class.from_token(encoded)]
      config.token_audience_url = nil
      tokens.each { |token| expect(token).to be_valid }
      expect(described_class.new(claims)).not_to be_valid
      expect(described_class.new(claims, expected_audience: uri)).to be_valid
      expect(described_class.from_token(encoded, expected_audience: uri)).to be_valid
      config.token_audience_url = uri
      [described_class.new(claims, expected_audience: nil), described_class.from_token(encoded, expected_audience: nil)].each do |token|
        expect(token.to_h.except(:exp)).to eq(claims.except(:exp))
        expect(token).not_to be_valid
        expect(token.errors.of_kind?(:aud, :invalid)).to be(true)
      end
    end

    it "does not accept validation context in a decoded claim hash" do
      encoded = TokenAuthority::JsonWebToken.encode(model.to_h.merge(expected_audience: uri))
      expect { described_class.from_token(encoded) }.to raise_error(ActiveModel::UnknownAttributeError)
      expect { described_class.from_token("malformed") }.to raise_error(JWT::DecodeError)
    end

    it "requires exact membership in a well-formed audience" do
      [uri, ["other", uri], [uri, "other"]].each do |aud|
        model.aud = aud
        expect(model).to be_valid
      end
      [nil, "", [], uri.upcase, uri.chomp("/"), "#{uri}path", [uri, nil], ["", uri], [uri, 1]].each do |aud|
        model.aud = aud
        expect(model).not_to be_valid
        expect(model.errors.of_kind?(:aud, aud.blank? ? :blank : :invalid)).to be(true)
      end
      expect(token_authority_session.reload.status).to eq("created")
    end

    %i[iss sub].each do |claim|
      it "suppresses revocation even with a simultaneous #{claim} error" do
        model.assign_attributes(:aud => "other", claim => "other")
        expect(model).not_to be_valid
        expect(model.errors.attribute_names).to include(:aud, claim)
        expect(token_authority_session.reload.status).to eq("created")
      end
    end

    it "serializes only claims, preserving first occurrence after canonicalization" do
      Timecop.freeze do
        exp = 1.hour.from_now.to_i
        resources = ["unregistered", uri.chomp("/"), uri, "unregistered"]
        token = described_class.default(exp:, user_id: 42, client_id: "client", resources:, scopes: %w[read write])
        expect(TokenAuthority::JsonWebToken.decode(token.to_encoded_token).symbolize_keys).to eq(
          aud: ["unregistered", uri], exp:, iat: Time.zone.now.to_i, iss: config.issuer_url,
          sub: "42", client_id: "client", scope: "read write", jti: token.jti
        )
        expect(token.jti).to match(TokenAuthority::Session::VALID_UUID_REGEX)
        single = described_class.default(exp:, user_id: 42, client_id: "client", resources: [uri, uri.chomp("/")])
        expect(single.aud).to eq(uri)
        expect(TokenAuthority::JsonWebToken.decode(single.to_encoded_token)).not_to have_key(:scope)
      end
    end

    it "rejects empty and malformed selections without a usable fallback" do
      config.token_audience_url = nil
      [[], [nil], [uri, " "], [42]].each do |resources|
        expect { described_class.default(exp: 123, user_id: 42, client_id: "client", resources:) }
          .to raise_error(ArgumentError, "access token requires a nonempty audience")
      end
    end
  end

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
    it "leaves the session active when the API audience is missing" do
      model.aud = ""
      expect(model).not_to be_valid
      expect(model.errors.of_kind?(:aud, :blank)).to be(true)
      expect(token_authority_session.reload).to be_created_status
    end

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

      context "when a resource is required" do
        before do
          allow(TokenAuthority.config).to receive(:require_resource).and_return(true)
        end

        it "ignores the optional-mode default rather than issuing without a selected resource" do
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
