-module(jargon_tests).

-include_lib("eunit/include/eunit.hrl").

argon2d_hash_verify_test() ->
  Password = gen_random_valid_password(),
  Salt = gen_random_valid_salt(),
  {ok, RawHash, EncodedHash} = jargon:hash(Password, Salt, argon2d, 32, 12, 1, 32),
  ?assertEqual(32, byte_size(RawHash)),
  ?assertEqual({ok, true}, jargon:verify(EncodedHash, Password)).

argon2i_hash_verify_test() ->
  Password = gen_random_valid_password(),
  Salt = gen_random_valid_salt(),
  {ok, RawHash, EncodedHash} = jargon:hash(Password, Salt, argon2i, 32, 12, 1, 32),
  ?assertEqual(32, byte_size(RawHash)),
  ?assertEqual({ok, true}, jargon:verify(EncodedHash, Password)).

argon2id_hash_verify_test() ->
  Password = gen_random_valid_password(),
  Salt = gen_random_valid_salt(),
  {ok, RawHash, EncodedHash} = jargon:hash(Password, Salt, argon2id, 32, 12, 1, 32),
  ?assertEqual(32, byte_size(RawHash)),
  ?assertEqual({ok, true}, jargon:verify(EncodedHash, Password)).

invalid_algorithm_test() ->
  {error, invalid_algorithm} =
    jargon:hash(<<"password">>, <<"salt">>, argon2, 32, 12, 1, 32).

salt_too_short_test() ->
  {error, salt_too_short} = jargon:hash(<<"password">>, <<"salt">>, argon2d, 32, 12, 1, gen_random_valid_hashlen()).

verify_invalid_algorithm_test() ->
  {error, invalid_algorithm} = jargon:verify(<<"$argon2$">>, <<"password">>).

%% Vectors for version 1.3 (v=19) from src/test.c of the Argon2 reference implementation.
argon2id_reference_vectors_test_() ->
  [{timeout, 60, fun() ->
     ?assertEqual({ok, base64:decode(<<Hash/binary, "=">>), Encoded},
                  jargon:hash(Password, Salt, argon2id, T, M, P, 32)),
     ?assertEqual({ok, true}, jargon:verify(Encoded, Password)),
     ?assertEqual({ok, false}, jargon:verify(Encoded, <<"wrong">>))
   end}
   || {T, M, P, Password, Salt, Params, Hash} <-
        [{2, 65536, 1, <<"password">>, <<"somesalt">>,
          <<"m=65536,t=2,p=1$c29tZXNhbHQ">>, <<"CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc">>},
         {2, 256, 1, <<"password">>, <<"somesalt">>,
          <<"m=256,t=2,p=1$c29tZXNhbHQ">>, <<"nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4">>},
         {2, 256, 2, <<"password">>, <<"somesalt">>,
          <<"m=256,t=2,p=2$c29tZXNhbHQ">>, <<"bQk8UB/VmZZF4Oo79iDXuL5/0ttZwg2f/5U52iv1cDc">>},
         {2, 65536, 1, <<"password">>, <<"diffsalt">>,
          <<"m=65536,t=2,p=1$ZGlmZnNhbHQ">>, <<"vfMrBczELrFdWP0ZsfhWsRPaHppYdP3MVEMIVlqoFBw">>}],
      Encoded <- [<<"$argon2id$v=19$", Params/binary, "$", Hash/binary>>]].

%% jargon 1.1.0 wrote v=13. Such a string is not valid for other implementations, but its own
%% hashes still verify, because the version is read from the string.
verify_hash_from_jargon_1_1_0_test() ->
  Encoded =
    <<"$argon2id$v=13$m=256,t=2,p=1$c29tZXNhbHQ$xKsYzpOAg/sO8wdvL7JCtpTCurLkp7K6T90hDPg5NhQ">>,
  ?assertEqual({ok, true}, jargon:verify(Encoded, <<"password">>)),
  ?assertEqual({ok, false}, jargon:verify(Encoded, <<"wrong">>)).

%% Generation functions

gen_random_int(Min, Max) ->
  crypto:strong_rand_bytes(4),
  <<Int:32/unsigned-integer>> = crypto:strong_rand_bytes(4),
  Int rem (Max - Min) + Min.

gen_random_valid_password() ->
  Bytes = gen_random_int(8, 64),
  base64:encode(
    crypto:strong_rand_bytes(Bytes)).

gen_random_valid_salt() ->
  Bytes = gen_random_int(32, 1024),
  base64:encode(
    crypto:strong_rand_bytes(Bytes)).

gen_random_valid_hashlen() ->
  gen_random_int(32, 1024).
