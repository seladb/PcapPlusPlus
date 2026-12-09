// light_pcapng.c
// Created on: Jul 23, 2016

// Copyright (c) 2016 Radu Velea

// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:

// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.

// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

#include "light_pcapng.h"

#include "light_debug.h"
#include "light_internal.h"
#include "light_util.h"
#include "light_platform.h"

#include <stdlib.h>
#include <string.h>
#include <stdint.h>

// Documentation from: https://github.com/pcapng/pcapng

// PCPP patch: computes the size of a block's options region in arithmetic that
// cannot underflow. local_offset is the number of bytes from the start of the
// block (including block type and length fields) to the start of the options
// region; the 4 trailing bytes of block total length are excluded. Returns 0
// when the block is too short to hold any options.
static int32_t __options_region_size(uint32_t block_total_length, int32_t local_offset)
{
   int64_t size = (int64_t)block_total_length - (int64_t)local_offset - (int64_t)sizeof(uint32_t);
   if (size <= 0)
      return 0;
   return size > INT32_MAX ? INT32_MAX : (int32_t)size;
}
// PCPP patch end

// PCPP patch: systematic rewrite of the option parser.
// The original implementation validated lengths with unsigned arithmetic like
// (max_len - 2 * sizeof(*local_memory)), which underflows when max_len is small
// and lets attacker-controlled option lengths drive reads past the end of the
// input. It also recursed once per option, so a long option chain exhausted the
// stack. This version tracks the remaining bytes in signed arithmetic, checks
// the available space before every read, and iterates instead of recursing.
static struct _light_option *__parse_options(uint32_t **memory, const int32_t max_len)
{
   struct _light_option *head = NULL;
   struct _light_option **tail = &head;
   const int32_t header_size = 2 * (int32_t)sizeof(uint16_t); // option code + option length
   int32_t remaining = max_len;
   uint16_t *local_memory = (uint16_t*)*memory;

   // Every iteration needs at least the 4-byte option header. Anything shorter
   // is not parseable, so stop without reading it.
   while (remaining >= header_size) {
      uint16_t option_code = local_memory[0];
      uint16_t option_length = local_memory[1];
      // Padding to 32-bit alignment, computed in a wide enough type so a large
      // option_length cannot wrap around.
      int32_t actual_length = (option_length + 3) & ~3;
      int32_t data_available = remaining - header_size;

      if (actual_length > data_available) {
         // The option body does not fit in the remaining input: malformed.
         break;
      }

      struct _light_option *opt = calloc(1, sizeof(struct _light_option));
      if (opt == NULL)
         break;

      opt->custom_option_code = option_code;
      opt->option_length = option_length;
      opt->data = calloc(1, actual_length == 0 ? 1 : (size_t)actual_length);
      if (opt->data == NULL)
      {
         free(opt);
         break;
      }
      memcpy(opt->data, (uint8_t*)local_memory + header_size, actual_length);

      *tail = opt;
      tail = &opt->next_option;

      int32_t consumed = header_size + actual_length;
      local_memory += consumed / (int32_t)sizeof(*local_memory);
      remaining -= consumed;

      if (option_code == 0) {
         DCHECK_ASSERT(opt->option_length, 0, light_stop);
         // End-of-options marker: the rest of the region is padding/garbage.
         remaining = 0;
         break;
      }
   }

   *memory = (uint32_t*)local_memory;
   return head;
}
// PCPP patch end

/// <summary>
/// Provided with a block pointer with populated type and length, this will actually parse out the body and options
/// </summary>
/// <param name="current">Block pointer with type and length filled out</param>
/// <param name="local_data">Pointer to data which constitutes block body</param>
/// <param name="block_start">Pointer to the start of the block data</param>
void parse_by_block_type(struct _light_pcapng *current, const uint32_t *local_data, const uint32_t *block_start)
{
   switch (current->block_type)
   {
      case LIGHT_SECTION_HEADER_BLOCK:
      { // PCPP patch
         DPRINT_HERE(LIGHT_SECTION_HEADER_BLOCK);
         struct _light_section_header *shb = calloc(1, sizeof(struct _light_section_header));
         struct _light_option *opt = NULL;
         uint32_t version = 0;
         int32_t local_offset = 0;

         // PCPP patch: the fixed section header fields are 16 bytes wide. A
         // block too short to hold them is malformed; leave the body zeroed
         // and parse no options instead of reading past the end of the input.
         if (current->block_total_length < 8 + 16 + sizeof(current->block_total_length))
         {
            current->block_body = (uint32_t*)shb;
            current->options = calloc(1, sizeof(struct _light_option));
            break;
         }
         // PCPP patch end

         shb->byteorder_magic = *local_data++;
         // TODO check byte order.
         version = *local_data++;
         shb->major_version = version & 0xFFFF;
         shb->minor_version = (version >> 16) & 0xFFFF;
         shb->section_length = *((uint64_t*)local_data);
         local_data += 2;

         current->block_body = (uint32_t*)shb;
         local_offset = (int32_t)((const uint8_t*)local_data - (const uint8_t*)block_start);
         opt = __parse_options((uint32_t **)&local_data, __options_region_size(current->block_total_length, local_offset));
         if (opt == NULL)
            opt = calloc(1, sizeof(struct _light_option));
         current->options = opt;
      }
      break;

      case LIGHT_INTERFACE_BLOCK:
      { // PCPP patch
         DPRINT_HERE(LIGHT_INTERFACE_BLOCK);
         struct _light_interface_description_block *idb = calloc(1, sizeof(struct _light_interface_description_block));
         struct _light_option *opt = NULL;
         int32_t local_offset = 0;

         // PCPP patch: the fixed interface description fields are 8 bytes wide.
         // A block too short to hold them is malformed; leave the body zeroed
         // and parse no options instead of reading past the end of the input.
         if (current->block_total_length < 8 + 8 + sizeof(current->block_total_length))
         {
            current->block_body = (uint32_t*)idb;
            current->options = calloc(1, sizeof(struct _light_option));
            break;
         }
         // PCPP patch end

         uint32_t link_reserved = *local_data++;
         idb->link_type = link_reserved & 0xFFFF;
         idb->reserved = (link_reserved >> 16) & 0xFFFF;
         idb->snapshot_length = *local_data++;
         current->block_body = (uint32_t*)idb;
         local_offset = (int32_t)((const uint8_t*)local_data - (const uint8_t*)block_start);
         opt = __parse_options((uint32_t **)&local_data, __options_region_size(current->block_total_length, local_offset));
         if (opt == NULL)
            opt = calloc(1, sizeof(struct _light_option));
         current->options = opt;
      }
      break;

      case LIGHT_ENHANCED_PACKET_BLOCK:
      { // PCPP Patch
         DPRINT_HERE(LIGHT_ENHANCED_PACKET_BLOCK);
         struct _light_enhanced_packet_block *epb = NULL;
         struct _light_option *opt = NULL;
         uint32_t interface_id;
         uint32_t timestamp_high;
         uint32_t timestamp_low;
         uint32_t captured_packet_length;
         uint32_t original_packet_length;
         int32_t local_offset;
         uint32_t actual_len = 0;

         // PCPP patch: the fixed enhanced packet fields are 20 bytes wide. A
         // block too short to hold them is malformed; leave a zeroed body and
         // parse no options instead of reading past the end of the input.
         if (current->block_total_length < 8 + 20 + sizeof(current->block_total_length))
         {
            current->block_body = calloc(1, sizeof(struct _light_enhanced_packet_block));
            current->options = calloc(1, sizeof(struct _light_option));
            break;
         }
         // PCPP patch end

         interface_id = *local_data++;
         timestamp_high = *local_data++;
         timestamp_low = *local_data++;
         captured_packet_length = *local_data++;
         original_packet_length = *local_data++;

         // PCPP Patch (GH #2180): captured_packet_length comes straight from the input.
         // Bound it to what this block can actually hold (as LIGHT_SIMPLE_PACKET_BLOCK does)
         // so a malformed length can't drive an oversized calloc()/memcpy().
         {
            uint32_t max_capture = 0;
            uint32_t overhead = 2 * sizeof(current->block_total_length) + sizeof(current->block_type) +
                                5 * sizeof(uint32_t);
            if (current->block_total_length > overhead)
               max_capture = current->block_total_length - overhead;
            if (captured_packet_length > max_capture)
               captured_packet_length = max_capture;
         }

         PADD32(captured_packet_length, &actual_len);

         epb = calloc(1, sizeof(struct _light_enhanced_packet_block) + actual_len);
         epb->interface_id = interface_id;
         epb->timestamp_high = timestamp_high;
         epb->timestamp_low = timestamp_low;
         epb->capture_packet_length = captured_packet_length;
         epb->original_capture_length = original_packet_length;

         memcpy(epb->packet_data, local_data, captured_packet_length); // Maybe actual_len?
         local_data += actual_len / sizeof(uint32_t);
         current->block_body = (uint32_t*)epb;
         local_offset = (int32_t)((const uint8_t*)local_data - (const uint8_t*)block_start);
         opt = __parse_options((uint32_t **)&local_data, __options_region_size(current->block_total_length, local_offset));
         if (opt == NULL)
            opt = calloc(1, sizeof(struct _light_option));
         current->options = opt;
      }
      break;

      case LIGHT_SIMPLE_PACKET_BLOCK:
      {
         DPRINT_HERE(LIGHT_SIMPLE_PACKET_BLOCK);
         struct _light_simple_packet_block *spb = NULL;

         // PCPP patch: a simple packet block must hold its 4-byte original
         // length field. Shorter blocks are malformed, and computing the data
         // length from them would underflow; leave a zeroed body instead of
         // reading past the end of the input.
         if (current->block_total_length < 8 + 4 + sizeof(current->block_total_length))
         {
            current->block_body = calloc(1, sizeof(struct _light_enhanced_packet_block));
            current->options = NULL; // No options defined by the standard for this block type.
            break;
         }
         // PCPP patch end

         uint32_t original_packet_length = *local_data++;
         uint32_t actual_len = current->block_total_length - 2 * sizeof(current->block_total_length) - sizeof(current->block_type) - sizeof(original_packet_length);

         spb = calloc(1, sizeof(struct _light_enhanced_packet_block) + actual_len);
         spb->original_packet_length = original_packet_length;

         memcpy(spb->packet_data, local_data, actual_len);
         local_data += actual_len / sizeof(uint32_t);
         current->block_body = (uint32_t*)spb;
         current->options = NULL; // No options defined by the standard for this block type.
      }
      break;

      case LIGHT_CUSTOM_DATA_BLOCK:
      {
         DPRINT_HERE(LIGHT_CUSTOM_DATA_BLOCK);
         struct _light_custom_nonstandard_block *cnb = NULL;
         struct _light_option *opt = NULL;
         uint32_t len;
         uint32_t reserved0;
         uint32_t reserved1;
         int32_t local_offset;
         uint32_t actual_len = 0;

         // PCPP patch: the fixed custom block fields are 12 bytes wide. A
         // block too short to hold them is malformed; leave a zeroed body and
         // parse no options instead of reading past the end of the input.
         if (current->block_total_length < 8 + 12 + sizeof(current->block_total_length))
         {
            current->block_body = calloc(1, sizeof(struct _light_custom_nonstandard_block));
            current->options = calloc(1, sizeof(struct _light_option));
            break;
         }
         // PCPP patch end

         len = *local_data++;
         reserved0 = *local_data++;
         reserved1 = *local_data++;

         // PCPP Patch (GH #2180): bound the attacker-controlled len to what this block can
         // hold before it sizes the calloc()/memcpy().
         {
            uint32_t max_len = 0;
            // overhead = block_type + leading/trailing block_total_length + len + reserved0 + reserved1
            uint32_t overhead = 2 * sizeof(current->block_total_length) + sizeof(current->block_type) +
                                3 * sizeof(uint32_t);
            if (current->block_total_length > overhead)
               max_len = current->block_total_length - overhead;
            if (len > max_len)
               len = max_len;
         }

         PADD32(len, &actual_len);
         cnb = calloc(1, sizeof(struct _light_custom_nonstandard_block) + actual_len);
         cnb->data_length = len;
         cnb->reserved0 = reserved0;
         cnb->reserved1 = reserved1;

         memcpy(cnb->packet_data, local_data, len); // Maybe actual_len?
         local_data += actual_len / sizeof(uint32_t);
         current->block_body = (uint32_t*)cnb;
         local_offset = (int32_t)((const uint8_t*)local_data - (const uint8_t*)block_start);
         opt = __parse_options((uint32_t **)&local_data, __options_region_size(current->block_total_length, local_offset));
         if (opt == NULL)
            opt = calloc(1, sizeof(struct _light_option));
         current->options = opt;
      }
      break;

      default: // Could not find registered block type. Copying data as RAW.
      {
         DPRINT_HERE(default);
         // PCPP patch: compute the raw body size only when the block is large
         // enough to hold its framing, otherwise the subtraction underflows.
         uint32_t raw_size = 0;
         if (current->block_total_length >= 2 * sizeof(current->block_total_length) + sizeof(current->block_type))
            raw_size = current->block_total_length - 2 * sizeof(current->block_total_length) - sizeof(current->block_type);
         // PCPP patch end
         if (raw_size > 0)
         {
            current->block_body = calloc(raw_size, 1);
            memcpy(current->block_body, local_data, raw_size);
            local_data += raw_size / (sizeof(*local_data));
         }
         else
         {
            current->block_body = NULL;
         }
      }
      break;
   }
}

// Parse memory and allocate _light_pcapng array.
static size_t __parse_mem_copy(struct _light_pcapng **iter, const uint32_t *memory, const size_t size)
{
   struct _light_pcapng *current = NULL;
   size_t bytes_read = 0;
   size_t remaining = size;
   size_t block_count = 0;

   *iter = NULL;

   while (remaining > 12) {
      const uint32_t *local_data = (const uint32_t *)(memory);

      uint32_t block_type = *local_data++;
      uint32_t block_total_length = *local_data++;

      DCHECK_INT(((block_total_length % 4) == 0), 0, light_stop);

      // PCPP Patch (GH #2180): block_total_length is read straight from the input and is
      // attacker-controlled. The DCHECK_* macros are no-ops in release builds, so reject
      // here any block that is smaller than the mandatory framing or claims more bytes
      // than are left in the buffer. This runs before the block is allocated and linked,
      // so a rejected block leaves no half-initialised entry in the list.
      // PCPP patch addition: the length must also be a multiple of 4, as the
      // format requires. An unaligned length desynchronises the block walk
      // (the advance below truncates to whole uint32s) and produces option
      // regions whose size is not a multiple of 4, which the option parser
      // must never be asked to trust.
      if (block_total_length < 12 || block_total_length > remaining || (block_total_length % 4) != 0)
      {
         break;
      }

      if (current == NULL) {
         current = calloc(1, sizeof(struct _light_pcapng));
         DCHECK_NULLP(current, return block_count);

         if (*iter == NULL) {
            *iter = current;
         }
      }
      else {
         current->next_block = calloc(1, sizeof(struct _light_pcapng));
         DCHECK_NULLP(current->next_block, return block_count);

         current = current->next_block;
      }

      current->block_type = block_type;
      current->block_total_length = block_total_length;

      parse_by_block_type(current, local_data, memory);

      // Compute offset and return new link.
      // Block total length.
      DCHECK_ASSERT((bytes_read = *local_data++), current->block_total_length, light_stop);

      bytes_read = current->block_total_length;
      remaining -= bytes_read;
      memory += bytes_read / sizeof(*memory);
      block_count++;
   }

   return block_count;
}



/// <summary>
/// Returns a full record as read out of the file
/// </summary>
/// <param name="fd">File to read from</param>
/// <returns>The block read from the file - may contain sub blocks</returns>
void light_read_record(light_file fd, light_pcapng *record)
{
   //FYI general block structure is like this

   //0                   1                   2                   3
   //0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
   //+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   //|                          Block Type                           |
   //+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   //|                     Block Total Length                        |
   //+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   ///                         Block Body                            /
   ///		         variable length, padded to 32 bits              /
   //+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   //|                     Block Total Length                        |
   //+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   if (record && *record)
      light_pcapng_release(*record);

   *record = NULL;

   light_pcapng current;

   //See the block type, if end of file this will tell us
   uint32_t blockType, blockSize, bytesRead;
   bytesRead = light_read(fd, &blockType, sizeof(blockType));
   if (bytesRead != sizeof(blockType) || (bytesRead == EOF && feof(fd->file)))
   {
      current = NULL;
      return;
   }

   //A block remains to be read so allocate here
   current = calloc(1, sizeof(struct _light_pcapng));
   DCHECK_NULLP(current, return);
   current->block_type = blockType;

   //From here on if there is malformed block data we need to release the block we just allocated!

   //Get block size
   bytesRead = light_read(fd, &current->block_total_length, sizeof(blockSize));
   if (bytesRead != sizeof(blockSize) || (bytesRead == EOF && feof(fd->file)))
   {
      free(current);
      current = NULL;
      return;
   }

   // PCPP patch: validate the attacker-controlled block length instead of
   // asserting on it. assert() is compiled out in release builds (so it never
   // protected anyone there) and is a denial of service in debug builds. The
   // length must cover the block framing and be a multiple of 4; anything else
   // is malformed input, which is a normal rejection, not a crash. This check
   // also runs before the subtraction below, so bytesToRead cannot underflow.
   if (current->block_total_length < 2 * sizeof(blockSize) + sizeof(blockType) ||
       (current->block_total_length % 4) != 0)
   {
      free(current);
      return;
   }
   // PCPP patch end

   //Pull out the block contents from the file
   const uint32_t bytesToRead = current->block_total_length - 2 * sizeof(blockSize) - sizeof(blockType);
   uint32_t *local_data = calloc(bytesToRead, 1);
   // PCPP patch: a failed allocation must not be read into.
   if (local_data == NULL)
   {
      free(current);
      return;
   }
   // PCPP patch end
   bytesRead = light_read(fd, local_data, bytesToRead);
   if (bytesRead != bytesToRead || (bytesRead == EOF && feof(fd->file)))
   {
      free(current);
      free(local_data);
      current = NULL;
      return;
   }

   //Need to move file to next record so read the footer, which is just the record length repeated
   bytesRead = light_read(fd, &blockSize, sizeof(blockSize));
   //Verify the two sizes match!!
   if (blockSize != current->block_total_length || bytesRead != sizeof(blockSize) || (bytesRead == EOF && feof(fd->file)))
   {
      free(current);
      free(local_data);
      current = NULL;
      return;
   }

   //This function needs a pointer to the "start" of the block which we don't actually have, but the block body always just has 8 bytes before it
   //So we just cheat by decrementing the data pointer back 8 bytes;
   parse_by_block_type(current, local_data, local_data - 2);

   free(local_data);
   *record = current;

   return;
}

light_pcapng light_read_from_memory(const uint32_t *memory, size_t size)
{
   struct _light_pcapng *head = NULL;
   __parse_mem_copy(&head, memory, size);
   return head;
}

static void __free_option(struct _light_option *option)
{
   // PCPP patch: iterate instead of recursing. Options are attacker-controlled
   // in number, and the recursive version used one stack frame per option.
   while (option != NULL)
   {
      struct _light_option *next = option->next_option;
      free(option->data);
      free(option);
      option = next;
   }
   // PCPP patch end
}

void light_pcapng_release(light_pcapng pcapng)
{
   light_pcapng iter = pcapng;
   uint32_t block_count = light_get_block_count(pcapng);
   light_pcapng *block_pointers = calloc(block_count, sizeof(light_pcapng));
   uint32_t i = 0;

   while (iter != NULL) {
      block_pointers[i] = iter;
      i++;
      iter = iter->next_block;
   }

   if(pcapng)
      pcapng->next_block = NULL;

   for (i = 0; i < block_count; ++i) {
      __free_option(block_pointers[i]->options);
      free(block_pointers[i]->block_body);
      free(block_pointers[i]);
   }

   free(block_pointers);
}

static int __option_count(struct _light_option *option)
{
   if (option == NULL)
      return 0;

   return 1 + __option_count(option->next_option);
}

char *light_pcapng_to_string(light_pcapng pcapng)
{
   if (pcapng == NULL)
      return NULL;

   light_pcapng iter = pcapng;
   uint32_t block_count = light_get_block_count(pcapng);
   size_t buffer_size = 128 * block_count;
   char *string = calloc(buffer_size, sizeof(char));
   char *offset = string;
   DCHECK_NULLP(offset, return NULL);

   while (iter != NULL) {
      char *next = calloc(128, 1);

      sprintf(next, "---\nType = 0x%X\nLength = %u\nData Pointer = %p\nOption count = %d\n---\n",
            iter->block_type, iter->block_total_length, (void*)iter->block_body, __option_count(iter->options));

      memcpy(offset, next, strlen(next));
      offset += strlen(next);
      free(next);
      iter = iter->next_block;
   }

   return string;
}

uint32_t *light_pcapng_to_memory(const light_pcapng pcapng, size_t *size)
{
   if (size == NULL) { // PCPP patch
      return NULL;
   }
   if (pcapng == NULL) {
      *size = 0;
		return NULL;
	}

   light_pcapng iterator = pcapng;
   size_t bytes = light_get_size(pcapng);
   uint32_t *block_mem = calloc(bytes, 1);
   uint32_t *block_offset = block_mem;
   DCHECK_NULLP(block_offset, return NULL);

   *size = 0;
   while (iterator != NULL && bytes > 0) {
      size_t body_length = iterator->block_total_length - 2 * sizeof(iterator->block_total_length) - sizeof(iterator->block_type);
      size_t option_length;
      uint32_t *option_mem = __get_option_size(iterator->options, &option_length);
      body_length -= option_length;

      block_offset[0] = iterator->block_type;
      block_offset[1] = iterator->block_total_length;
      memcpy(&block_offset[2], iterator->block_body, body_length);
      memcpy(&block_offset[2 + body_length / 4], option_mem, option_length);
      block_offset[iterator->block_total_length / 4 - 1] = iterator->block_total_length;

      DCHECK_ASSERT(iterator->block_total_length, body_length + option_length + 3 * sizeof(uint32_t), light_stop);
      block_offset += iterator->block_total_length / 4;
      bytes -= iterator->block_total_length;
      *size += iterator->block_total_length;

      free(option_mem);
      iterator = iterator->next_block;
   }

   return block_mem;
}

size_t light_pcapng_to_file_stream(const light_pcapng pcapng, light_file file)
{
   light_pcapng iterator = pcapng;
   uint32_t *block_mem = NULL;
   uint32_t block_size = 0;

   size_t total_bytes = 0;
   while (iterator != NULL)
   {
      if (block_size < iterator->block_total_length)
      {
         //TODO this block of memory could be kept with the file and re-used as the reconstruction buffer
         //Until the output file is actually closed
         block_mem = realloc(block_mem, iterator->block_total_length);
         block_size = iterator->block_total_length;
      }
      DCHECK_NULLP(block_mem, return 0);
      size_t body_length = iterator->block_total_length - 2 * sizeof(iterator->block_total_length) - sizeof(iterator->block_type);
      size_t option_length;
      uint32_t *option_mem = __get_option_size(iterator->options, &option_length);
      body_length -= option_length;

      block_mem[0] = iterator->block_type;
      block_mem[1] = iterator->block_total_length;
      memcpy(&block_mem[2], iterator->block_body, body_length);
      memcpy(&block_mem[2 + body_length / 4], option_mem, option_length);
      block_mem[iterator->block_total_length / 4 - 1] = iterator->block_total_length;

      DCHECK_ASSERT(iterator->block_total_length, body_length + option_length + 3 * sizeof(uint32_t), light_stop);

      free(option_mem);
      total_bytes += iterator->block_total_length;
      light_write(file, block_mem, iterator->block_total_length);
      iterator = iterator->next_block;
   }

   free(block_mem);

   return total_bytes;
}

int light_pcapng_validate(light_pcapng p0, uint32_t *p1)
{
   light_pcapng iterator0 = p0;
   uint32_t *iterator1 = p1;
   int block_count = 0;

   while (iterator0 != NULL && iterator1 != NULL) { // XXX find a better stop condition.
      if (iterator0->block_type != iterator1[0] ||
            iterator0->block_total_length != iterator1[1]) {
         fprintf(stderr, "Block type or length mismatch at block %d!\n", block_count);
         fprintf(stderr, "Expected type: 0x%X == 0x%X and expected length: %u == %u\n",
               iterator0->block_type, iterator1[0], iterator0->block_total_length, iterator1[1]);
         return 0;
      }
      size_t size = 0;
      light_pcapng next_block = iterator0->next_block;
      iterator0->next_block = NULL; // This might be quite intrusive.
      uint32_t *mem = light_pcapng_to_memory(iterator0, &size);
      if (memcmp(mem, iterator1, size) != 0) {
         iterator0->next_block = next_block;
         free(mem);
         fprintf(stderr, "Block contents mismatch!\n");
         return 0;
      }

      free(mem);
      iterator0->next_block = next_block;
      iterator0 = iterator0->next_block;

      iterator1 += iterator1[1] / sizeof(uint32_t);
      block_count++;
   }

   return 1;
}

uint32_t light_get_block_count(const light_pcapng pcapng)
{
   uint32_t count = 0;
   light_pcapng iterator = pcapng;

   while (iterator != NULL) {
      count++;
      iterator = iterator->next_block;
   }

   return count;
}

light_pcapng light_get_block(const light_pcapng pcapng, uint32_t index)
{
   light_pcapng iterator = pcapng;
   while (iterator != NULL && index != 0) {
      index--;
      iterator = iterator->next_block;
   }

   return iterator;
}

void light_pcapng_historgram(const light_pcapng pcapng, uint32_t (*key_master)(const light_pcapng),
      light_pair **hist, size_t *size, size_t *rejected)
{
   light_pcapng iterator = pcapng;
   size_t dropped = 0;
   size_t sz = 0;
   size_t i;

   *hist = NULL;

   while (iterator != NULL) {
      uint32_t key = key_master(iterator);
      if (key != LIGHT_KEY_REJECTED) {
         int found = 0;
         for (i = 0; i < sz; ++i) {
            if ((*hist)[i].key == key) {
               found = 1;
               (*hist)[i].val++;
               break;
            }
         }

         if (found == 0) {
            *hist = realloc(*hist, (sz + 1) * sizeof(light_pair));
            (*hist)[sz].key = key;
            (*hist)[sz].val = 1;
            sz++;
         }
      }
      else {
         dropped++;
      }
      iterator = iterator->next_block;
   }

   *size = sz;

   if (rejected != NULL)
      *rejected = dropped;
}

size_t light_get_size(const light_pcapng pcapng)
{
   light_pcapng iterator = pcapng;
   size_t size = 0;

   while (iterator != NULL) {
      size += iterator->block_total_length;
      iterator = iterator->next_block;
   }

   return size;
}

int light_iterate(const light_pcapng pcapng, light_boolean (*stop_fn)(const light_pcapng, void *), void *args)
{
   int iterations = 0;
   light_pcapng iterator = pcapng;

   while (iterator != NULL) {
      if (stop_fn(iterator, args) == LIGHT_FALSE) {
         break;
      }
      iterations++;
      iterator = iterator->next_block;
   }

   return iterations;
}

int light_get_block_info(const light_pcapng pcapng, light_info info_flag, void *info_data, size_t *data_size)
{
   if (pcapng == NULL || info_flag < 0 || info_flag > LIGHT_INFO_MAX) {
      return LIGHT_INVALID_ARGUMENT;
   }

   switch (info_flag) {
   case LIGHT_INFO_TYPE:
   {
      uint32_t *type = (uint32_t *)info_data;
      if (type)
         *type = pcapng->block_type;
      if (data_size)
         *data_size = sizeof(*type);
      break;
   }
   case LIGHT_INFO_LENGTH:
   {
      uint32_t *length = (uint32_t *)info_data;
      if (length)
         *length = pcapng->block_total_length;
      if (data_size)
         *data_size = sizeof(*length);
      break;
   }
   case LIGHT_INFO_BODY:
   {
      uint32_t **body = (uint32_t **)info_data;
      if (body)
         *body = pcapng->block_body;
      if (data_size)
         *data_size = sizeof(*body);
      break;
   }
   case LIGHT_INFO_OPTIONS:
   {
      light_option *body = (light_option *)info_data;
      if (body)
         *body = pcapng->options;
      if (data_size)
         *data_size = sizeof(*body);
      break;
   }
   default:
      break;
   }

   return LIGHT_SUCCESS;
}
