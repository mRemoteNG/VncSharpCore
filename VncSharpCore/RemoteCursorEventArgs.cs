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

namespace VncSharpCore
{
	/// <summary>
	/// Describes the mouse pointer of the remote desktop, for clients that draw it themselves.
	/// </summary>
	public class RemoteCursorEventArgs : EventArgs
	{
		public RemoteCursorEventArgs(Size size, Point hotspot, int[] pixels)
		{
			Size = size;
			Hotspot = hotspot;
			Pixels = pixels;
		}

		/// <summary>
		/// The size of the pointer. An empty size means that the remote desktop hides its pointer.
		/// </summary>
		public Size Size { get; }

		/// <summary>
		/// The point within the image that marks the pointer's position.
		/// </summary>
		public Point Hotspot { get; }

		/// <summary>
		/// The image, row by row, as 32-bit ARGB values. Transparent pixels are zero.
		/// </summary>
		public int[] Pixels { get; }
	}
}
