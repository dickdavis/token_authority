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

  it "distinguishes legacy spelling from exact API spelling" do
    [nil, uri, uri.chomp("/")].each do |url|
      config.token_audience_url = url
      expect(config.legacy_resource_audience_url).to eq(url || uri)
      expect(config.access_token_audience_for).to eq(uri)
    end
    config.token_audience_url = "https://other.example.com"
    expect(config.legacy_resource_audience_url).to be_nil
    expect(config.access_token_audience_for(nil)).to be_nil
    expect(config.issuer_url).to eq("https://issuer.example.com")
    [:api, "api"].each { |key| expect(config.access_token_audience_for(key)).to eq(uri) }
    [:unknown, "", " ", 1, false].each { |key| expect(config.access_token_audience_for(key)).to be_nil }
  end

  it "uses the first entry only for metadata and audience_url, even for duplicate URIs" do
    [uri, "https://other.example.com"].each do |other|
      config.resources[:other] = {resource: other}
      expect(config.protected_resource_for(:unknown)).to equal(entry)
      expect(config.audience_url).to eq(uri)
      expect(config.legacy_resource_audience_url).to be_nil
      expect(config.access_token_audience_for).to be_nil
      expect(config.access_token_audience_for(:other)).to eq(other)
      expect { config.validate! }.not_to raise_error
    end
  end

  it "distinguishes absent from malformed registries" do
    config.token_audience_url = uri
    [nil, {}].each do |resources|
      config.resources = resources
      expect(config.access_token_audience_for).to eq(uri)
      expect(config.access_token_audience_for(:api)).to be_nil
    end
    config.resources = []
    expect(config.access_token_audience_for).to be_nil
    expect(config.resource_registry).to eq({})
    expect { config.validate! }.to raise_error(TokenAuthority::ConfigurationError, "resources must be a hash")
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
    expect(config.access_token_audience_for(:unknown)).to be_nil
    expect(config.resource_registry.size).to eq(1)
    expect { config.validate! }.to raise_error(TokenAuthority::ConfigurationError, "resource :bad must be a hash")
    config.resources.delete(:bad)
    [-> { config.validate! }, -> { config.access_token_audience_for }, -> { config.access_token_audience_for(:api) }].each do |lookup|
      expect(&lookup).to raise_error(TokenAuthority::ConfigurationError, "conflicting resource URI spellings for #{uri.chomp("/")}")
    end
  end

  it "does not infer a default by discarding malformed entries" do
    [nil, {}, {resource: " "}, {resource: 42}].each do |bad|
      config.resources[:bad] = bad
      expect(config.access_token_audience_for).to be_nil
      expect(config.access_token_audience_for(:bad)).to be_nil
      expect(config.canonical_resource_uris).to eq({uri.chomp("/") => uri})
      expect { config.validate! }.to raise_error(TokenAuthority::ConfigurationError, /resource :bad/)
    end
    expect(config.resource_registry).to include("42" => "42")
  end
end
