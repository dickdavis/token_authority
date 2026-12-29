# frozen_string_literal: true

RSpec.shared_context "with configured resource URIs" do
  before do
    config = TokenAuthority.config.dup
    config.token_issuer_url = "http://localhost:3000/"
    config.resources = configured_resources.each_with_index.to_h do |(uri, name), index|
      [:"resource_#{index}", {resource: uri, resource_name: name}]
    end
    allow(TokenAuthority).to receive(:config).and_return(config)
  end
end
