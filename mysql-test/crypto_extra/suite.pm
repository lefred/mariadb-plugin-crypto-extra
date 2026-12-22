package My::Suite::Crypto_extra;

@ISA = qw(My::Suite);

return "No CRYPTO_EXTRA plugin" unless $ENV{CRYPTO_EXTRA_SO};
return "Not run for embedded server" if $::opt_embedded_server;

sub is_default { 1 }

bless { };
