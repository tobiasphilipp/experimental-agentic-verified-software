with GNAT.Sockets;

package SSH.Transport.Connection with SPARK_Mode => Off is

   procedure Handle (Socket : GNAT.Sockets.Socket_Type);

end SSH.Transport.Connection;
