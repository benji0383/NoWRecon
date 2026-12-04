"""NoWRecon startup banner."""
from __future__ import annotations

BANNER = r"""
                             .  °  .                         .  j'
                           . '                              : '
                        d'    ,d$$?:.                d?
                      J'  ,$$Z$$Ii:.        ª°
                     d7 j$$Z$$Sii:-   d'
                     ?p SS$$$$S?i:-. $'
                      °:?$Z$$S?:'  .$'$'
                     dp, 'ª?S?i:',°
                     ?¨ª?,oS%.¨   .
                   ,g%¬,.j$$$?i:-,iS$jp   _
                  •?  `  7ª?Si:'   ¬.    ¨¨`ª?p,¬•.
                  j?  ,p:jb¨¨47-,j`47'
                 d' .47'  ?`¨¨? d7'   `$:
               ?'  j:'       `j?       `jL
               :  :ª'          sL        `?k
               .  :?           `jb         ¨j,`ª:,,.
                  j'             ?k           `ª?i
                  i               `?.
       ███╗   ██╗      :  ██╗    ██╗██████╗ :k
      ████╗  ██║      .  ██║    ██║██╔══██╗ `°..
     ██╔██╗ ██║ ██████╗ ██║ █╗ ██║██████╔╝   █████╗   ██████╗ ██████╗ ██████╗
    ██║╚██╗██║██╔═══██╗██║███╗██║██╔══██╗  ██╔══██╗  ██╔════╝██╔═══██╗██╔══██╗
   ██║  ╚████║██║   ██║╚███╔███╔╝██║  ██║  █████╔═╝  ██║     ██║   ██║██║  ██║
  ╚═╝  ╚═══╝╚██████╔╝  ╚══╝╚══╝ ╚═╝  ╚═╝  ╚██████╗  ╚██████╗╚██████╔╝╚═╝  ╚═╝
"""


def print_banner(version: str = "", color: str = "") -> None:
    """Print the banner using the terminal default color unless a color is supplied."""
    reset = "\\033[0m" if color else ""
    print(f"{color}{BANNER}{reset}")
    print("                         by Rebellionkid")
    print("             https://github.com/Rebellionxkid/NoWRecon")
    if version:
        print(f"{color}v{version}{reset}")
