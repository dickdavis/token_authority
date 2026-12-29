# frozen_string_literal: true

module TokenAuthority
  # Resource indicators can differ by one trailing slash; explicit selections
  # use the registered spelling in the JWT. Metadata has its own fallback.
  # @api private
  class ResourceRegistry
    def self.normalize_uri(uri)
      uri.blank? ? uri : uri.to_s.chomp("/")
    end

    def initialize(resources)
      @resources = resources
    end

    def display_names
      entries.each_value.with_object({}) do |entry, names|
        uri = resource_uri(entry)
        next if uri.blank?

        normalized = self.class.normalize_uri(uri)
        names[normalized] = entry[:resource_name] || normalized
      end
    end

    def canonical_uris
      entries.each_value.with_object({}) do |entry, uris|
        uri = resource_uri(entry)
        next unless nonblank_string?(uri)

        normalized = self.class.normalize_uri(uri)
        if uris.key?(normalized) && uris[normalized] != uri
          raise ConfigurationError, "conflicting resource URI spellings for #{normalized}"
        end

        uris[normalized] = uri
      end
    end

    def validate_entries!
      unless @resources.nil? || @resources.is_a?(Hash)
        raise ConfigurationError, "resources must be a hash"
      end

      entries.each do |key, entry|
        unless entry.is_a?(Hash)
          raise ConfigurationError, "resource :#{key} must be a hash"
        end

        uri = resource_uri(entry)
        if uri.blank?
          raise ConfigurationError, "resource :#{key} is missing the required :resource field"
        end

        unless uri.is_a?(String)
          raise ConfigurationError, "resource :#{key} must have a string :resource field"
        end
      end
    end

    def protected_resource_for(key)
      return unless entries.any?

      selected = entries[key.to_sym] if key.present?
      selected || first_entry
    end

    def sole_audience
      return unless entries.one?

      uri = resource_uri(first_entry)
      uri if nonblank_string?(uri)
    end

    def canonicalize(indicators)
      uris = canonical_uris
      indicators.map { |uri| uris.fetch(self.class.normalize_uri(uri), uri) }
    end

    private

    def entries
      @resources.is_a?(Hash) ? @resources : {}
    end

    def first_entry
      entries.each_value.first
    end

    def resource_uri(entry)
      entry[:resource] if entry.is_a?(Hash)
    end

    def nonblank_string?(value)
      value.is_a?(String) && value.present?
    end
  end
end
