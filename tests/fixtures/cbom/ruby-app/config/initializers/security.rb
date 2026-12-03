Rails.application.config.active_support.hash_digest_class = OpenSSL::Digest::SHA1
Rails.application.config.active_support.key_generator_hash_digest_class = OpenSSL::Digest::SHA256

module MyDigest
  class MD5
    def self.hexdigest(value) = value
  end
end

MyDigest::MD5.hexdigest('not crypto')
