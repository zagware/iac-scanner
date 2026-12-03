namespace :keys do
  task :generate do
    key = OpenSSL::PKey::EC.generate('prime256v1')
    signer = OpenSSL::PKey.generate_key('ED25519')
    derived = OpenSSL::PKCS5.pbkdf2_hmac(ENV['PASS'], 'salt', 20_000, 32, 'sha256')
    puts <<~MSG
      Generated #{key.class} and #{signer.class}; Digest::MD5 here is text.
    MSG
    puts derived.bytesize
  end
end
