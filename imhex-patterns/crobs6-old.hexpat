#pragma author bang1338
#pragma description Cookie Run: Ovenbreak encrypted file format
#pragma endian little

/*
    Cookie Run: Ovenbreak encrypted file format
	by bang1338, 2025
*/

import std.mem;
import std.sys;

struct Header {
    // that's it, i guess
    u8 magic[12] [[color("FF0000"), comment("Signature")]];
    u32 id [[color("00FF00"), comment("Id")]]; // got from few version
};

struct FileFormat {
    Header header;
    u8 enc_content[while(!std::mem::eof())] [[color("FFFF00"), comment("File content, encrypted")]];
};

fn validate_header(Header header) {
    return header.magic[0] == 0x29 && 
           header.magic[1] == 0x01 && 
           header.magic[2] == 0x38 && 
           header.magic[3] == 0xFD && 
           header.magic[4] == 0xB3 && 
           header.magic[5] == 0x29 && 
           header.magic[6] == 0x45 && 
           header.magic[7] == 0x5E && 
           header.magic[8]  == 0x00 && 
           header.magic[9]  == 0x01 && 
           header.magic[10] == 0x00 && 
           header.magic[11] == 0x00 ;
};

FileFormat file_data @ 0x00;

std::assert(validate_header(file_data.header), "Invalid file header!");