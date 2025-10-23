import os
import sys
import argparse
import security
from environment import Environment
import uuid



def main():

    # create/parse options
    arg_parser = argparse.ArgumentParser(description='Secure network messaging',)
    arg_parser.add_argument('-k', '--key', help="user AES key file for returning user authentication and exits")
    arg_parser.add_argument('-n', '--new', action='store_true', help="creates a new user and contacts file")
    arg_parser.add_argument('-c', '--contact', help="user contacts file name. If used with -n the provided argument will be the name of the new file")
    arg_parser.add_argument('-cs', '--private_signature', help="private signature key file")
    arg_parser.add_argument('-ps', '--public_signature', help="public signature key file")
    arg_parser.add_argument('-l', '--listen', help="port number for listening to connections")
    arg_parser.add_argument('-s', '--send', help="client port for sending")
    arg_parser.add_argument('-d', '--destination', help="destionation address")
    args = arg_parser.parse_args()


    # create a new contacs file and encrypt it
    if args.new == True:
        new_key = security.r_bytes(16)
        id = uuid.uuid4()

        if args.contact:
            workspace = Environment(new_key, (), args.contact)
        else:
            workspace = Environment(new_key, ())
        
        workspace.create_key_file(str(id))
        workspace.create_cert_files(str(id))

        sys.exit(0)

    # confirm keys
    contacts_key = None
    private_sig = None
    public_sig = None

    try:
        with open(args.key, 'rb') as f:
            contacts_key = f.read()
        with open(args.private_signature, 'rb') as f:
            private_sig = f.read()
        with open(args.public_signature, 'rb') as f:
            public_sig = f.read()

    except Exception as e:
        print("one or more keys are not found")
        sys.exit(1)

    workspace = Environment(contacts_key, (private_sig, public_sig), args.contact)


    
    try:
        modes = ['client', 'server', 'exit']
        mode_str = 'initilize as client or server? : '
        mode = input(mode_str)
        
        while mode != 'exit':

            if mode not in modes:
                mode_str = 'initilize as client or server? : '

            if mode == 'server':
                workspace.establish_connection_server(int(args.listen), "localhost")
                mode_str = 'restart as client or server? : '
            elif mode == 'client':
                workspace.establish_connection_client(str(args.destination), int(args.send))
                mode_str = 'restart as client or server? : '
            

            mode = input(mode_str)
    except KeyboardInterrupt:
        print('interupted by keyboard, exiting...')



if __name__ == "__main__":
    main()
