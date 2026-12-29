# frozen_string_literal: true

require "rails_helper"

RSpec.describe TokenAuthority::Configuration, "resource resolution" do
  subject(:config) { described_class.new }

  let(:uri) { "https://API.example/Path/" }

  before do
    config.require_scope = false
    config.token_issuer_url = "https://issuer.example"
    config.resources = {api: {resource: uri}}
  end

  it "checks required scopes before malformed resources" do
    config.require_scope = true
    config.resources = []
    expect { config.validate! }.to raise_error(TokenAuthority::ConfigurationError, "require_scope is true but no scopes are configured")

    config.require_scope = false
    expect { config.validate! }.to raise_error(TokenAuthority::ConfigurationError, "resources must be a hash")
  end

  it "checks required resources before the issuer" do
    config.resources = {}
    config.token_issuer_url = nil
    expect { config.validate! }.to raise_error(TokenAuthority::ConfigurationError, "require_resource is true but no resources are configured")

    config.require_resource = false
    expect { config.validate! }.to raise_error(TokenAuthority::ConfigurationError, /no issuer URL configured/)
  end

  it "keeps tolerant display lookups separate from strict validation" do
    [{}, {resource: " "}, {resource: 5}].each do |entry|
      config.resources[:bad] = entry
      expect(config.access_token_audience_for).to be_nil
      expect(config.access_token_audience_for(:bad)).to be_nil
      expect(config.canonical_resource_uris.values).to eq([uri])
      reason = entry[:resource].blank? ? "is missing the required :resource field" : "must have a string :resource field"
      expect { config.validate! }.to raise_error(TokenAuthority::ConfigurationError, "resource :bad #{reason}")
    end
    expect(config.resource_registry["5"]).to eq("5")
  end
end
