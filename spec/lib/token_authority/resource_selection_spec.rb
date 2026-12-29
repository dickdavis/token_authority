# frozen_string_literal: true

require "rails_helper"

RSpec.describe TokenAuthority::Configuration, "resource selection" do
  subject(:config) { described_class.new }

  let(:uri) { "https://API.example.com/Path/" }
  let(:entry) { {resource: uri, authorization_servers: ["https://issuer.example.com"]} }

  before do
    config.require_scope = false
    config.resources = {api: entry}
  end

  it "uses the exact provider default only in optional-resource mode" do
    config.token_audience_url = uri.chomp("/")
    expect(config.default_access_token_audience).to be_nil
    expect(config.access_token_audience_for).to eq(uri)

    config.require_resource = false
    expect(config.default_access_token_audience).to eq(uri.chomp("/"))
    expect(config.access_token_audience_for).to eq(uri.chomp("/"))
    expect(config.issuer_url).to eq("https://issuer.example.com")
  end

  it "uses the first entry only for metadata, even for duplicate resource URIs" do
    signer = TokenAuthority.config
    config.active_signing_key_id = signer.active_signing_key_id
    config.private_signing_key = signer.private_signing_key.private_to_pem
    config.public_signing_keys = signer.public_signing_keys

    [uri, "https://other.example.com"].each do |other|
      config.resources[:other] = {resource: other}
      expect(config.protected_resource_for(:unknown)).to equal(entry)
      expect(config.default_access_token_audience).to be_nil
      expect(config.access_token_audience_for).to be_nil
      expect { config.validate! }.not_to raise_error
    end
  end

  it "keeps the optional fallback independent of registry shape" do
    config.require_resource = false
    config.token_audience_url = "https://other.example.com"
    [nil, {}, {api: entry}, {api: entry, other: {resource: uri}}, []].each do |resources|
      config.resources = resources
      expect(config.default_access_token_audience).to eq("https://other.example.com")
    end
    expect(config.resource_registry).to eq({})
    expect { config.validate! }.to raise_error(TokenAuthority::ConfigurationError, "resources must be a hash")
  end

  it "keeps the app's expected audience independent of what the provider issues" do
    config.require_resource = false
    config.token_audience_url = "https://other.example.com"
    config.expected_access_token_audience = uri
    expect(config.default_access_token_audience).to eq("https://other.example.com")
    expect(config.access_token_audience_for).to eq(uri)

    config.expected_access_token_audience = " "
    expect(config.access_token_audience_for).to be_nil
  end

  it "rebuilds both maps after nested changes and removes only one slash" do
    expect(config.resource_registry).to eq({uri.chomp("/") => uri.chomp("/")})
    expect(config.access_token_audience_for).to eq(uri)
    entry.merge!(resource: "#{uri}/", resource_name: "API")
    expect(config.resource_registry).to eq({uri => "API"})
    expect(config.canonical_resource_uris).to eq({uri => "#{uri}/"})
    expect(config.access_token_audience_for).to eq("#{uri}/")
  end

  it "keeps tolerant lookups separate from ordered validation" do
    config.resources[:alias] = {resource: uri.chomp("/")}
    config.resources[:bad] = nil
    expect(config.access_token_audience_for).to be_nil
    expect(config.resource_registry.size).to eq(1)
    expect { config.validate! }.to raise_error(TokenAuthority::ConfigurationError, "resource :bad must be a hash")
    config.resources.delete(:bad)
    [-> { config.validate! }, -> { config.canonicalize_resource_indicators([uri]) }].each do |lookup|
      expect(&lookup).to raise_error(TokenAuthority::ConfigurationError, "conflicting resource URI spellings for #{uri.chomp("/")}")
    end
  end

  it "does not infer a local audience by discarding malformed entries" do
    [nil, {}, {resource: " "}, {resource: 42}].each do |bad|
      config.resources[:bad] = bad
      expect(config.access_token_audience_for).to be_nil
      expect(config.canonical_resource_uris).to eq({uri.chomp("/") => uri})
      expect { config.validate! }.to raise_error(TokenAuthority::ConfigurationError, /resource :bad/)
    end
    expect(config.resource_registry).to include("42" => "42")
  end
end
