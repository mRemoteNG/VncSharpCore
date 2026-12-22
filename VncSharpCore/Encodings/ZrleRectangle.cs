// VncSharp - .NET VNC Client Library
// Copyright (C) 2008 David Humphrey
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program; if not, write to the Free Software
// Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA

using System;
using System.Drawing;
using System.IO;

namespace VncSharpCore.Encodings
{
	/// <summary>
	/// Implementation of ZRLE encoding, as well as drawing support. See RFB Protocol document v. 3.8 section 6.6.5.
	/// </summary>
	public sealed class ZrleRectangle : EncodedRectangle
	{
		private const int TILE_WIDTH = 64;
		private const int TILE_HEIGHT = 64;

		private readonly int[] palette = new int[128];

		public ZrleRectangle(RfbProtocol rfb, Framebuffer framebuffer, Rectangle rectangle)
			: base(rfb, framebuffer, rectangle, RfbProtocol.ZRLE_ENCODING)
		{
		}

		public override void Decode()
		{
			rfb.ZrleReader.DecodeStream();

			var data = rfb.ZrleReader.Remaining;
			var pixels = framebuffer.Pixels;
			var stride = rectangle.Width;

			for (var ty = 0; ty < rectangle.Height; ty += TILE_HEIGHT) {
				var th = Math.Min(rectangle.Height - ty, TILE_HEIGHT);

				for (var tx = 0; tx < rectangle.Width; tx += TILE_WIDTH) {
					var tw = Math.Min(rectangle.Width - tx, TILE_WIDTH);
					var start = ty * stride + tx;

					var subencoding = data[0];
					data = data.Slice(1);

					if (subencoding >= 17 && subencoding <= 127 || subencoding == 129)
						throw new InvalidDataException("Invalid subencoding value");

					var isRLE = (subencoding & 128) != 0;
					var paletteSize = subencoding & 127;

					if (paletteSize > 0)
						ReadPixels(ref data, new Span<int>(palette, 0, paletteSize));

					if (paletteSize == 1) {
						// Solid tile
						for (var y = 0; y < th; y++)
							new Span<int>(pixels, start + y * stride, tw).Fill(palette[0]);
					} else if (isRLE) {
						ReadRuns(ref data, pixels, start, stride, tw, th, paletteSize > 0);
					} else if (paletteSize == 0) {
						// Raw pixel data
						for (var y = 0; y < th; y++)
							ReadPixels(ref data, new Span<int>(pixels, start + y * stride, tw));
					} else {
						ReadPackedPalette(ref data, pixels, start, stride, tw, th, paletteSize);
					}
				}
			}
		}

		/// <summary>
		/// Reads as many pixels as fit in <paramref name="target"/> and converts them to GDI+ colour values.
		/// </summary>
		private void ReadPixels(ref ReadOnlySpan<byte> data, Span<int> target)
		{
			switch (framebuffer.BitsPerPixel) {
				case 32: {
					// CPIXEL: 24-bit colours travel as three bytes
					var source = data.Slice(0, target.Length * 3);
					for (int i = 0, j = 0; i < target.Length; i++, j += 3)
						target[i] = source[j] | source[j + 1] << 8 | source[j + 2] << 16 | 0xFF << 24;
					data = data.Slice(source.Length);
					break;
				}
				case 16: {
					var colours = framebuffer.Colours16;
					var source = data.Slice(0, target.Length * 2);
					for (int i = 0, j = 0; i < target.Length; i++, j += 2)
						target[i] = colours[source[j] | source[j + 1] << 8];
					data = data.Slice(source.Length);
					break;
				}
				default: {
					var source = data.Slice(0, target.Length);
					for (var i = 0; i < target.Length; i++)
						target[i] = PixelReader8.ToColour(source[i], rfb);
					data = data.Slice(source.Length);
					break;
				}
			}
		}

		private void ReadPackedPalette(ref ReadOnlySpan<byte> data, int[] pixels, int start, int stride, int tw, int th, int paletteSize)
		{
			var bits = paletteSize > 4 ? 4 : paletteSize > 2 ? 2 : 1;
			var mask = (1 << bits) - 1;
			var rowLength = (tw * bits + 7) / 8;	// every row starts on a byte boundary

			for (var y = 0; y < th; y++) {
				var target = new Span<int>(pixels, start + y * stride, tw);
				int b = 0, bitsLeft = 0, next = 0;
				for (var x = 0; x < target.Length; x++) {
					if (bitsLeft == 0) {
						b = data[next++];
						bitsLeft = 8;
					}
					bitsLeft -= bits;
					target[x] = palette[b >> bitsLeft & mask];
				}
				Skip(ref data, rowLength);
			}
		}

		private void ReadRuns(ref ReadOnlySpan<byte> data, int[] pixels, int start, int stride, int tw, int th, bool usePalette)
		{
			int x = 0, y = 0;
			var remaining = tw * th;
			var single = new Span<int>(new int[1]);

			while (remaining > 0) {
				int colour;
				var hasLength = true;
				if (usePalette) {
					var index = data[0];
					Skip(ref data, 1);
					hasLength = (index & 128) != 0;
					colour = palette[index & 127];
				} else {
					ReadPixels(ref data, single);
					colour = single[0];
				}

				var length = 1;
				if (hasLength) {
					int next = 0;
					byte b;
					do {
						b = data[next++];
						length += b;
					} while (b == byte.MaxValue && length <= remaining);
					Skip(ref data, next);
				}
				if (length > remaining)
					throw new InvalidDataException("ZRLE decoder: A run is longer than its tile.");
				remaining -= length;

				// A run may continue over several rows of the tile
				while (length > 0) {
					var count = Math.Min(length, tw - x);
					new Span<int>(pixels, start + y * stride + x, count).Fill(colour);
					length -= count;
					x += count;
					if (x == tw) {
						x = 0;
						y++;
					}
				}
			}
		}

		private void Skip(ref ReadOnlySpan<byte> data, int count)
		{
			data = data.Slice(count);
		}
	}
}
