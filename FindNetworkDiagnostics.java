package com.axuan.vivoe2eeprover;

/** Extract only the final numeric callback; never retain a log message. */
final class FindNetworkDiagnostics {
 static Integer resultCode(String tag,String message) {
  if(tag==null||message==null||!tag.contains("FindNetWork")||!message.startsWith("open call back:"))return null;
  String number=message.substring("open call back:".length()).trim();
  if(!number.matches("-?[0-9]{1,10}"))return null;
  try{return Integer.valueOf(number);}catch(NumberFormatException invalid){return null;}
 }
}
