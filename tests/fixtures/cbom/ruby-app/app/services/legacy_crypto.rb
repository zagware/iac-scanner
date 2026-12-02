# frozen_string_literal: true

require 'openssl'
require 'digest'

# Legacy helpers. Digest::MD5.hexdigest(x) in a comment is not code.
class LegacyCrypto
  CIPHER = 'des-ede3'.freeze

  def gravatar(email)
    "https://www.gravatar.com/avatar/#{Digest::MD5.hexdigest(email.downcase)}"
  end

  def encrypt(data, key)
    cipher = OpenSSL::Cipher.new(CIPHER)
    cipher.encrypt
    cipher.key = key
    cipher.update(data) + cipher.final
  end

  def modern(data)
    cipher = OpenSSL::Cipher::AES.new(256, :GCM)
    cipher.encrypt
    cipher.update(data)
  end

  def dynamic(bits)
    OpenSSL::Cipher.new("aes-#{bits}-cbc")
  end

  def keypair
    OpenSSL::PKey::RSA.new 1024
  end

  def signature(key, data)
    OpenSSL::HMAC.hexdigest(OpenSSL::Digest.new('SHA1'), key, data)
  end

=begin
  OpenSSL::PKey::DSA.generate(512)
=end

  def label
    'Digest::SHA1.hexdigest'
  end
end
