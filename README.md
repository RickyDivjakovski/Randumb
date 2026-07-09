
# Randumb Algorithm

Randumb is an algorithm based on the closest you can get to randomness without heavy crytography (I think).

## I challenge the internet to reverse this, i also challenge the internet to improve this.

How it works -
- Timestamp is generated
- System checks if it can be divided by 2
- SHA-256 hashes the timestamp (recursively until a sum is generated with 6 or more numbers)
- SHA-256 sum generatd has all letters removed and is trimmer down to the trailing 6 numbers
- Last 6 digits are split in half E.G. 113698 gets split into 113 and 698
- Based on if the timestamp was able to be divided by 2 or not determins if the first or second half is ran through XOR128 or LCG and if the second half is ran through XOR128 or LCG
- Both 3 digit numbers are appended to outpu a random 6 digit number

### Project inspired by Zanzlanz video (https://www.youtube.com/watch?v=XDsYPXRCXAs&t=27s) 
### Give him a follow!