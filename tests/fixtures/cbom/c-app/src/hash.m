#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonCrypto.h>

@implementation Hasher
- (NSData *)digest:(NSData *)data {
    unsigned char out[CC_MD5_DIGEST_LENGTH];
    CC_MD5(data.bytes, (CC_LONG)data.length, out);
    CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding | kCCOptionECBMode,
            key, kCCKeySizeAES128, NULL, in, inLen, buf, bufLen, &moved);
    return [self MD5:data];
}
@end
