# frozen_string_literal: true

require "rails_helper"

RSpec.describe TokenAuthority::Configuration, "active signer" do
  subject(:config) { described_class.new }

  let(:rsa_key) { OpenSSL::PKey::RSA.generate(2048) }

  before do
    config.require_scope = false
    config.require_resource = false
    config.token_issuer_url = "https://auth.example.com"
    config.public_signing_keys = [{kid: "current", public_key: rsa_key.public_to_pem}]
  end

  it "resolves a matching private key and ID" do
    config.active_signing_key_id = "current"
    config.private_signing_key = rsa_key.private_to_pem

    expect { config.validate! }.not_to raise_error
    kid, signer = config.active_signer
    expect(kid).to eq("current")
    expect(signer).to be_private
    expect(signer.public_to_der).to eq(rsa_key.public_to_der)
  end

  it "rejects missing signer settings even with a published key" do
    expect { config.validate! }.to raise_error(TokenAuthority::ConfigurationError, "active_signing_key_id must be a nonblank string")
  end

  it "requires an active ID when a private key is set" do
    config.private_signing_key = rsa_key.private_to_pem

    expect { config.validate! }.to raise_error(TokenAuthority::ConfigurationError, "active_signing_key_id must be a nonblank string")
  end

  it "requires a private key when the active ID is set" do
    config.active_signing_key_id = "current"

    expect { config.validate! }.to raise_error(TokenAuthority::ConfigurationError, "private_signing_key is required")
  end

  it "rejects an unpublished ID without disclosing it" do
    config.active_signing_key_id = "unpublished"
    config.private_signing_key = rsa_key.to_pem

    expect { config.validate! }.to raise_error(TokenAuthority::ConfigurationError, "active_signing_key_id is not in public_signing_keys")
  end

  it "rejects a private key that does not match the selected public key" do
    config.active_signing_key_id = "current"
    config.private_signing_key = OpenSSL::PKey::RSA.generate(2048).private_to_pem

    expect { config.validate! }.to raise_error(TokenAuthority::ConfigurationError, "private_signing_key does not match the active public key")
  end

  it "rejects a malformed key without exposing its content or OpenSSL error" do
    pem = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"

    expect { config.private_signing_key = pem }.to raise_error(
      TokenAuthority::ConfigurationError, "private_signing_key contains a malformed private key"
    ) { |error| expect(error.cause).to be_nil }
  end

  it "rejects public keys, non-RSA keys, and short RSA keys" do
    keys = [rsa_key.public_to_pem, OpenSSL::PKey::EC.generate("prime256v1").private_to_pem,
      OpenSSL::PKey::RSA.generate(1024).private_to_pem]

    keys.each do |pem|
      expect { config.private_signing_key = pem }.to raise_error(TokenAuthority::ConfigurationError, /private_signing_key must contain/)
    end
  end
end
