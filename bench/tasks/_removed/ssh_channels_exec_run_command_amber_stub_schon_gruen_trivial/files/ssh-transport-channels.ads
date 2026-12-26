--  Namespace parent for the SSH connection-protocol channel handlers (RFC 4254):
--  the interactive PTY shell relay and one-shot command exec.  They live at the
--  transport layer (their dependencies -- SSH.Transport.IO / Key_Derivation --
--  already point here), rather than as top-level SSH.* peers of the crypto.
package SSH.Transport.Channels is
   pragma Pure;
end SSH.Transport.Channels;
