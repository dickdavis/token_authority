# frozen_string_literal: true

require "rails_helper"

RSpec.describe TokenAuthority::ResourceRegistry do
  let(:uri) { "https://API.example/Path/" }
  let(:indicator) { uri.chomp("/") }

  it "keeps the last display name for repeated registrations of the same URI" do
    registry = described_class.new(first: {resource: uri, resource_name: "First"}, second: {resource: uri, resource_name: "Second"})
    expect(registry.display_names).to eq(indicator => "Second")
    expect(registry.canonical_uris).to eq(indicator => uri)
    expect(registry.sole_audience).to be_nil
  end

  it "preserves indicator order and configured spelling when mapping to audiences" do
    registry = described_class.new(api: {resource: uri})
    other = "https://other.example/"
    expect(registry.canonicalize([indicator, other, uri])).to eq([uri, other, uri])
  end

  it "reports ambiguous spelling when resolving indicators" do
    registry = described_class.new(api: {resource: uri}, alias: {resource: indicator})
    expect { registry.canonicalize([indicator]) }
      .to raise_error(TokenAuthority::ConfigurationError, "conflicting resource URI spellings for #{indicator}")
  end
end
