#pragma author bang1338
#pragma description Widevine keybox format
#pragma endian little

/*
    Widevine keybox hex pattern for ImHex
	by bang1338, 2026
	
    Reference:
	https://android.googlesource.com/platform/hardware/ti/omap4-aah/+/master/security/tf_sdk/include/OEMCrypto.h
	https://en.wikipedia.org/wiki/Widevine
*/

import std.mem;
import std.sys;
import std.hash;

struct Header {
    char deviceID[32] [[color("FF0000"), comment("Device ID")]];
    u8 deviceKey[16] [[color("FFFF00"), comment("Device Key (AES-128)")]];
    u8 provTK[72] [[color("00FF00"), comment("Provisioning Token")]];
    char magic[4] [[color("FF00FF"), comment("Signature \"kbox\"")]];
    u8 crc[4] [[color("0000FF"), comment("CRC32")]]; 
};

// i hate rust y'know.
struct thedat {
    char data[124];
};

struct FileFormat {
    Header header;
};

fn validate_header(Header header) {
    return header.magic[0] == 'k' && 
           header.magic[1] == 'b' && 
           header.magic[2] == 'o' && 
           header.magic[3] == 'x' ;
};

fn kbox_valid(Header header) {
    thedat body @ 0x00;
    
	/*
	    Size: 124 (because except CRC32)
	    poly:    0x04C11DB7
		init:    0xFFFFFFFF
		xorout:  0x0
		reflect: no (both)
	*/
    u32 computed = std::hash::crc32(body.data, 0xFFFFFFFF, 0x04C11DB7, 0x00000000, false, false);
    
    // sorry for being cursed like this
    u32 stored = header.crc[3]         |
                 (header.crc[2] << 8)  |
                 (header.crc[1] << 16) |
                 (header.crc[0] << 24);
    
    // std::print(computed);
    // std::print(stored);
    return computed == stored;
};

FileFormat file_data @ 0x00;

std::assert(validate_header(file_data.header), "[Widevine Keybox] Invalid file header!");

if(kbox_valid(file_data.header)) {
    std::print("[Widevine Keybox] Valid Keybox!");
}
else {
    std::print("[Widevine Keybox] Invalid Keybox!");
};