# frozen_string_literal: true

require "rails_helper"

RSpec.describe TokenAuthority::Configuration, "public signing keys" do
  subject(:config) { described_class.new }

  let(:rsa_key) { OpenSSL::PKey::RSA.generate(2048) }
  let(:public_pem) { rsa_key.public_to_pem }

  before do
    config.require_scope = false
    config.require_resource = false
    config.token_issuer_url = "https://auth.example.com"
  end

  it "defaults to no published keys" do
    expect(config.public_signing_keys).to eq([])
    expect(config.public_signing_jwks).to eq(keys: [])
  end

  it "exports only the public RS256 JWK fields and preserves the configured IDs" do
    next_key = OpenSSL::PKey::RSA.generate(2048)
    config.public_signing_keys = [
      {kid: "current", public_key: public_pem},
      {kid: "next", public_key: next_key.public_to_pem}
    ]

    expect { config.validate! }.not_to raise_error
    keys = config.public_signing_jwks.fetch(:keys)
    expect(keys.map { |key| key.fetch(:kid) }).to eq(%w[current next])
    keys.zip([rsa_key, next_key]).each do |jwk, rsa|
      expect(jwk).to match(kty: "RSA", n: a_kind_of(String), e: a_kind_of(String),
        kid: a_kind_of(String), alg: "RS256", use: "sig")
      imported = JWT::JWK.import(jwk).keypair
      expect(imported).not_to be_private
      expect(imported.public_to_der).to eq(rsa.public_to_der)
    end
  end

  it "serves the same JWKS snapshot until the keys are reassigned" do
    config.public_signing_keys = [{kid: "current", public_key: public_pem}]
    current_jwks = config.public_signing_jwks
    expect(config.public_signing_jwks).to equal(current_jwks)

    config.public_signing_keys = [{kid: "next", public_key: public_pem}]
    expect(config.public_signing_jwks.fetch(:keys).map { |key| key.fetch(:kid) }).to eq(["next"])

    config.public_signing_keys = []
    expect(config.public_signing_jwks).to eq(keys: [])
  end

  it "isolates the configured and published snapshots from mutation" do
    kid = +"current"
    pem = public_pem.dup
    entries = [{kid: kid, public_key: pem}]
    config.public_signing_keys = entries

    kid.replace("changed")
    pem.clear
    entries.clear

    expect(config.public_signing_keys).to eq([{kid: "current", public_key: public_pem}])
    jwk = config.public_signing_jwks.fetch(:keys).first
    expect(jwk.fetch(:kid)).to eq("current")
    expect { jwk.fetch(:n).clear }.to raise_error(FrozenError)
  end

  it "keeps the previous snapshot if reassignment fails" do
    config.public_signing_keys = [{kid: "current", public_key: public_pem}]
    current_jwks = config.public_signing_jwks

    expect { config.public_signing_keys = [{kid: "next"}] }
      .to raise_error(TokenAuthority::ConfigurationError, /public key PEM/)
    expect(config.public_signing_jwks).to equal(current_jwks)
    expect(config.public_signing_keys).to eq([{kid: "current", public_key: public_pem}])
  end

  it "rejects a setting that is not an array" do
    expect { config.public_signing_keys = {kid: "current", public_key: public_pem} }
      .to raise_error(TokenAuthority::ConfigurationError, /must be an array/)
  end

  [nil, "", " \t", :current].each do |kid|
    it "rejects #{kid.inspect} as a key ID" do
      expect { config.public_signing_keys = [{kid: kid, public_key: public_pem}] }
        .to raise_error(TokenAuthority::ConfigurationError, /nonblank string kid/)
    end
  end

  it "publishes entries with string field names" do
    config.public_signing_keys = [{"kid" => "current", "public_key" => public_pem}]

    expect(config.public_signing_keys).to eq([{kid: "current", public_key: public_pem}])
    expect(config.public_signing_jwks.fetch(:keys).first.fetch(:kid)).to eq("current")
  end

  it "prefers symbol fields when both forms are present" do
    config.public_signing_keys = [
      {"kid" => "ignored", "public_key" => "ignored", :kid => "current", :public_key => public_pem}
    ]

    expect(config.public_signing_keys).to eq([{kid: "current", public_key: public_pem}])
  end

  it "rejects duplicate IDs even across symbol and string field names" do
    entries = [{kid: "current", public_key: public_pem}, {"kid" => "current", "public_key" => public_pem}]

    expect { config.public_signing_keys = entries }
      .to raise_error(TokenAuthority::ConfigurationError, /duplicate kid/)
  end

  it "rejects a missing public key" do
    expect { config.public_signing_keys = [{kid: "current"}] }
      .to raise_error(TokenAuthority::ConfigurationError, /public key PEM/)
  end

  it "rejects a malformed PEM without exposing the key input in the error" do
    pem = "-----BEGIN PUBLIC KEY-----\nc2VjcmV0\n-----END PUBLIC KEY-----\n"

    expect { config.public_signing_keys = [{kid: "current", public_key: pem}] }
      .to raise_error(TokenAuthority::ConfigurationError,
        "public_signing_keys entry 1 contains a malformed public key") do |error|
        expect(error.cause).to be_nil
    end
  end

  it "rejects a private PEM, even if appended to a public PEM" do
    [rsa_key.private_to_pem, public_pem + rsa_key.private_to_pem].each do |pem|
      expect { config.public_signing_keys = [{kid: "current", public_key: pem}] }
        .to raise_error(TokenAuthority::ConfigurationError, /public key PEM/)
    end
  end

  it "rejects non-RSA public keys" do
    ec_key = OpenSSL::PKey::EC.generate("prime256v1")

    expect { config.public_signing_keys = [{kid: "current", public_key: ec_key.public_to_pem}] }
      .to raise_error(TokenAuthority::ConfigurationError, /must contain an RSA public key/)
  end

  it "rejects RSA keys shorter than 2048 bits" do
    short_key = OpenSSL::PKey::RSA.generate(1024)

    expect { config.public_signing_keys = [{kid: "current", public_key: short_key.public_to_pem}] }
      .to raise_error(TokenAuthority::ConfigurationError, /at least 2048 bits/)
  end
end
