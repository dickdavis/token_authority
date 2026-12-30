# frozen_string_literal: true

require "rails_helper"
require "generators/token_authority/install/install_generator"
require "tmpdir"

RSpec.describe TokenAuthority::Generators::InstallGenerator do
  it "adds the authorization server routes to the host app" do
    Dir.mktmpdir do |directory|
      routes = Pathname(directory).join("config/routes.rb")
      routes.dirname.mkpath
      routes.write("Rails.application.routes.draw do\nend\n")

      described_class.new([], {quiet: true}, destination_root: directory).add_routes

      expect(routes.readlines.map(&:strip)).to include("token_authority_auth_server_routes")
    end
  end
end
