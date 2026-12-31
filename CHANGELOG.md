# Changelog

## 1.1.0-emqx.1

- Use Argon2 version 1.3 (`v=19`) for new hashes. Version 1.1.0 wrote `v=13` and a hash that other
  implementations cannot verify. Hashes from version 1.1.0 still verify.
- Compute the lanes in the calling dirty scheduler instead of one OS thread per lane.
- Include the Argon2 sources instead of a git submodule with an SSH URL.

## v1.1.0

- Windows compilation support (thanks [@mine-tech-oficial](https://github.com/mine-tech-oficial)!)

## v1.0.1

- Fix compile warnings (thanks [@lpil](https://github.com/lpil)!)

## v1.0.0

- Initial release
