# MGsrf
**A .srf file extractor and packager for the You Don't Know Jack engine I wrote in Python**

USAGE: `py mgsrf.py <extract/pack> <path to srf>`

This was initially a challenge for myself to use AI to code way less, and I think I pulled it off quite well!

NOTE: very likely to be extremely buggy, do feel free to modify the code for your own use

Supported "files" inside the SRF file:
- STR
- STRL/Wrds/Mtch/Root/Dcoy
- STR#
- ANS#
- qhdr
- Used
- Audio formats - only IMA4 ADPCM (.aifc) supported currently! (+ experimental WAV and AIFF)
- Any "unknown" formats (will be dumped as raw)

Graphics are not yet supported (they are extracted as unknown) but planned

Source code will only have the latest version, check releases to get history of versions (i have developed MGsrf before i made the repo)

Thanks to https://github.com/Mwyann/ydkjs/blob/master/extractor/SRF.bt for most of how SRF files work

<sub>shoutouts to https://thereri.de/ (my main inspiration)</sub>
